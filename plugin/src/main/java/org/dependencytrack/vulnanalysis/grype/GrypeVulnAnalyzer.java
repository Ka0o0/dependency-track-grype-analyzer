/*
 * This file is part of Dependency-Track.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) OWASP Foundation. All Rights Reserved.
 */
package org.dependencytrack.vulnanalysis.grype;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import org.cyclonedx.proto.v1_7.Bom;
import org.cyclonedx.proto.v1_7.Classification;
import org.cyclonedx.proto.v1_7.Component;
import org.cyclonedx.proto.v1_7.Property;
import org.cyclonedx.proto.v1_7.Vulnerability;
import org.cyclonedx.proto.v1_7.VulnerabilityAffects;
import org.dependencytrack.vulnanalysis.api.RetryableVulnAnalysisException;
import org.dependencytrack.vulnanalysis.api.VulnAnalyzer;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class GrypeVulnAnalyzer implements VulnAnalyzer {

    private static final Logger LOGGER = LoggerFactory.getLogger(GrypeVulnAnalyzer.class);
    private static final ObjectMapper JSON_MAPPER = new ObjectMapper()
            .setSerializationInclusion(JsonInclude.Include.NON_NULL);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(30);

    private final HttpClient httpClient;
    private final String apiBaseUrl;
    private final @Nullable String apiToken;
    private final boolean ignoreUnfixed;

    GrypeVulnAnalyzer(
            HttpClient httpClient,
            String apiBaseUrl,
            @Nullable String apiToken,
            boolean ignoreUnfixed) {
        this.httpClient = httpClient;
        this.apiBaseUrl = apiBaseUrl.replaceAll("/+$", "");
        this.apiToken = apiToken;
        this.ignoreUnfixed = ignoreUnfixed;
    }

    @Override
    public Bom analyze(Bom bom) throws InterruptedException {
        final var packages = new ArrayList<GrypePackage>();
        GrypeOs os = null;
        GrypeOs osCandidate = null;

        for (final Component component : bom.getComponentsList()) {
            if (isInternalComponent(component)) {
                continue;
            }

            if (component.getType() == Classification.CLASSIFICATION_OPERATING_SYSTEM) {
                if (os == null && !component.getVersion().isEmpty()) {
                    os = new GrypeOs(component.getName(), component.getVersion());
                } else if (os == null) {
                    LOGGER.debug("Skipping OS component without version: {}", component.getName());
                }
                continue;
            }

            if (osCandidate == null && !component.getPurl().isEmpty()) {
                try {
                    osCandidate = osFromPurl(new PackageURL(component.getPurl()));
                } catch (MalformedPackageURLException e) {
                    LOGGER.debug("Failed to parse PURL '{}' for OS detection", component.getPurl(), e);
                }
            }

            final GrypePackage pkg = toPackage(component);
            if (pkg != null) {
                packages.add(pkg);
            }
        }

        if (os == null) {
            os = osCandidate;
        }

        if (packages.isEmpty() && os == null) {
            LOGGER.debug("No analyzable components found; Skipping analysis");
            return Bom.getDefaultInstance();
        }

        final List<GrypeFinding> findings =
                scan(new GrypeScanRequest(packages, os, new GrypeScanOptions(ignoreUnfixed)));

        return assembleVdr(findings);
    }

    private static @Nullable GrypeOs osFromPurl(PackageURL purl) {
        final GrypeDistro distro = distroFromPurl(purl);
        return distro == null ? null : new GrypeOs(distro.family(), distro.name());
    }

    private static @Nullable GrypeDistro distroFromPurl(PackageURL purl) {
        return parseDistro(qualifier(purl, "distro"));
    }

    private static @Nullable String qualifier(PackageURL purl, String key) {
        if (purl.getQualifiers() == null) {
            return null;
        }
        final String value = purl.getQualifiers().get(key);
        return value == null || value.isBlank() ? null : value;
    }

    private static @Nullable GrypeDistro parseDistro(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        final int separator = value.lastIndexOf('-');
        if (separator <= 0 || separator == value.length() - 1) {
            return null;
        }
        return new GrypeDistro(value.substring(0, separator), value.substring(separator + 1));
    }

    private static @Nullable Integer epochFromPurl(PackageURL purl) {
        final String epoch = qualifier(purl, "epoch");
        if (epoch == null) {
            return null;
        }
        try {
            return Integer.valueOf(epoch);
        } catch (NumberFormatException e) {
            LOGGER.debug("Ignoring invalid epoch '{}' in PURL '{}'", epoch, purl);
            return null;
        }
    }

    private static @Nullable GrypeUpstream parseUpstream(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        final String trimmed = value.trim();
        if (trimmed.endsWith(".src.rpm")) {
            return parseSourceRpm(trimmed);
        }
        final int separator = trimmed.indexOf('@');
        if (separator <= 0) {
            return new GrypeUpstream(trimmed, null);
        }
        final String version = trimmed.substring(separator + 1).trim();
        return new GrypeUpstream(trimmed.substring(0, separator).trim(), version.isEmpty() ? null : version);
    }

    private static @Nullable GrypeUpstream parseSourceRpm(String value) {
        final String withoutSuffix = value.substring(0, value.length() - ".src.rpm".length());
        final int releaseSeparator = withoutSuffix.lastIndexOf('-');
        if (releaseSeparator <= 0) {
            return null;
        }
        final String release = withoutSuffix.substring(releaseSeparator + 1);
        final String nameAndVersion = withoutSuffix.substring(0, releaseSeparator);
        final int versionSeparator = nameAndVersion.lastIndexOf('-');
        if (versionSeparator <= 0) {
            return null;
        }
        final String name = nameAndVersion.substring(0, versionSeparator);
        final String version = nameAndVersion.substring(versionSeparator + 1) + "-" + release;
        return new GrypeUpstream(name, version);
    }

    private static List<GrypeUpstream> upstreamsFrom(PackageURL purl, Map<String, String> properties) {
        final var upstreams = new LinkedHashMap<String, GrypeUpstream>();
        addUpstream(upstreams, qualifier(purl, "upstream"));
        addUpstream(upstreams, qualifier(purl, "sourcerpm"));

        final String srcName = properties.get("aquasecurity:trivy:SrcName");
        if (srcName != null && !srcName.isBlank()) {
            final String srcVersion = properties.get("aquasecurity:trivy:SrcVersion");
            addUpstream(upstreams, srcVersion == null || srcVersion.isBlank()
                    ? srcName
                    : srcName + "@" + srcVersion);
        }
        addUpstream(upstreams, properties.get("grype:upstream"));
        return new ArrayList<>(upstreams.values());
    }

    private static void addUpstream(Map<String, GrypeUpstream> upstreams, String value) {
        final GrypeUpstream upstream = parseUpstream(value);
        if (upstream == null || upstream.name().isEmpty()) {
            return;
        }
        upstreams.putIfAbsent(upstream.name() + "@" + upstream.version(), upstream);
    }

    private @Nullable GrypePackage toPackage(Component component) {
        if (component.getPurl().isEmpty()) {
            LOGGER.debug("Skipping component without PURL: {}", component.getName());
            return null;
        }

        final PackageURL purl;
        try {
            purl = new PackageURL(component.getPurl());
        } catch (MalformedPackageURLException e) {
            LOGGER.warn("Failed to parse PURL '{}'; Skipping", component.getPurl(), e);
            return null;
        }

        if (purl.getVersion() == null) {
            LOGGER.debug("Skipping component with PURL without version: {}", component.getPurl());
            return null;
        }

        if (component.getBomRef().isEmpty()) {
            LOGGER.warn("Skipping component without BOM ref: {}", component.getName());
            return null;
        }

        final var properties = new LinkedHashMap<String, String>();
        for (final Property property : component.getPropertiesList()) {
            properties.put(property.getName(), property.getValue());
        }

        final String name = "golang".equalsIgnoreCase(purl.getType())
                && purl.getNamespace() != null
                && !purl.getNamespace().isBlank()
                ? purl.getNamespace() + "/" + purl.getName()
                : purl.getName();
        final GrypeDistro distro = distroFromPurl(purl);
        final List<GrypeUpstream> upstreams = upstreamsFrom(purl, properties);

        return new GrypePackage(
                component.getBomRef(),
                purl.toString(),
                name,
                purl.getVersion(),
                purl.getType(),
                component.getCpe().isEmpty() ? null : component.getCpe(),
                epochFromPurl(purl),
                upstreams.isEmpty() ? null : upstreams,
                distro,
                properties.isEmpty() ? null : properties);
    }

    private List<GrypeFinding> scan(GrypeScanRequest request) throws InterruptedException {
        final byte[] requestBody;
        try {
            requestBody = JSON_MAPPER.writeValueAsBytes(request);
        } catch (JsonProcessingException e) {
            throw new UncheckedIOException("Failed to serialize scan request", e);
        }

        final String url = "%s/v1/scans".formatted(apiBaseUrl);
        final var requestBuilder = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Accept", "application/json")
                .header("Content-Type", "application/json")
                .timeout(REQUEST_TIMEOUT)
                .POST(HttpRequest.BodyPublishers.ofByteArray(requestBody));
        // The Grype server only requires a token when one was configured for it.
        if (apiToken != null) {
            requestBuilder.header("Authorization", "Bearer " + apiToken);
        }

        final HttpResponse<byte[]> response;
        try {
            response = httpClient.send(requestBuilder.build(), HttpResponse.BodyHandlers.ofByteArray());
        } catch (IOException e) {
            final String message = "Grype API request to %s failed".formatted(url);
            RetryableVulnAnalysisException.throwIfRetryableNetworkError(e, message);
            throw new UncheckedIOException(message, e);
        }

        if (response.statusCode() >= 200 && response.statusCode() < 300) {
            return parseScanResponse(response.body());
        }

        RetryableVulnAnalysisException.throwIfRetryableHttpError(response);
        throw new IllegalStateException(
                "Grype API request to %s failed with status %d".formatted(url, response.statusCode()));
    }

    private static List<GrypeFinding> parseScanResponse(byte[] responseBody) {
        final GrypeScanResponse scanResponse;
        try {
            scanResponse = JSON_MAPPER.readValue(responseBody, GrypeScanResponse.class);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to parse scan response", e);
        }

        return scanResponse.findings() != null ? scanResponse.findings() : List.of();
    }

    private Bom assembleVdr(List<GrypeFinding> findings) {
        final var vulnBuilderByVulnId = new LinkedHashMap<String, Vulnerability.Builder>();

        for (final GrypeFinding finding : findings) {
            if (finding.vulnerabilityId() == null || finding.vulnerabilityId().isEmpty()) {
                LOGGER.warn("Finding without vulnerability ID; Skipping");
                continue;
            }
            if (finding.bomRef() == null || finding.bomRef().isEmpty()) {
                LOGGER.warn(
                        "Vulnerability {} reported without BOM ref; Skipping", finding.vulnerabilityId());
                continue;
            }

            final Vulnerability.Builder vulnBuilder = vulnBuilderByVulnId.computeIfAbsent(
                    finding.vulnerabilityId(), _ -> GrypeModelConverter.convert(finding));

            vulnBuilder.addAffects(
                    VulnerabilityAffects.newBuilder().setRef(finding.bomRef()).build());
        }

        if (vulnBuilderByVulnId.isEmpty()) {
            return Bom.getDefaultInstance();
        }

        return Bom.newBuilder()
                .addAllVulnerabilities(vulnBuilderByVulnId.values().stream()
                        .map(Vulnerability.Builder::build)
                        .toList())
                .build();
    }

    private static boolean isInternalComponent(Component component) {
        return component.getPropertiesList().stream()
                .anyMatch(property ->
                        "dependencytrack:internal:is-internal-component".equalsIgnoreCase(property.getName()));
    }
}
