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

import org.dependencytrack.plugin.api.ExtensionContext;
import org.dependencytrack.plugin.api.ExtensionTestResult;
import org.dependencytrack.plugin.api.RuntimeConfigurable;
import org.dependencytrack.plugin.api.Testable;
import org.dependencytrack.plugin.api.config.ConfigRegistry;
import org.dependencytrack.plugin.api.config.InvalidRuntimeConfigException;
import org.dependencytrack.plugin.api.config.RuntimeConfig;
import org.dependencytrack.plugin.api.config.RuntimeConfigSpec;
import org.dependencytrack.vulnanalysis.api.VulnAnalyzer;
import org.dependencytrack.vulnanalysis.api.VulnAnalyzerFactory;
import org.dependencytrack.vulnanalysis.api.VulnAnalyzerRequirement;
import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.EnumSet;

import static java.util.Objects.requireNonNull;

final class GrypeVulnAnalyzerFactory implements VulnAnalyzerFactory, RuntimeConfigurable, Testable {

    private static final Duration TEST_REQUEST_TIMEOUT = Duration.ofSeconds(10);

    private @Nullable ConfigRegistry configRegistry;
    private @Nullable HttpClient httpClient;

    @Override
    public String extensionName() {
        return "grype";
    }

    @Override
    public String displayName() {
        return "Grype";
    }

    @Override
    public Class<? extends VulnAnalyzer> extensionClass() {
        return GrypeVulnAnalyzer.class;
    }

    @Override
    public void init(ExtensionContext context) {
        configRegistry = context.configRegistry();
        httpClient = context.httpClient();
    }

    @Override
    public VulnAnalyzer create() {
        requireNonNull(configRegistry);
        requireNonNull(httpClient);

        final var config = configRegistry.getRuntimeConfig(GrypeVulnAnalyzerConfigV1.class);
        if (!config.isEnabled()) {
            throw new IllegalStateException("Analyzer is disabled");
        }

        return new GrypeVulnAnalyzer(
                httpClient,
                config.getApiUrl().toString(),
                config.getApiToken(),
                config.isIgnoreUnfixed());
    }

    @Override
    public boolean isEnabled() {
        requireNonNull(configRegistry);
        return configRegistry.getRuntimeConfig(GrypeVulnAnalyzerConfigV1.class).isEnabled();
    }

    @Override
    public EnumSet<VulnAnalyzerRequirement> analyzerRequirements() {
        return EnumSet.of(
                VulnAnalyzerRequirement.COMPONENT_PURL,
                VulnAnalyzerRequirement.COMPONENT_TYPE);
    }

    @Override
    public RuntimeConfigSpec runtimeConfigSpec() {
        return RuntimeConfigSpec.of(
                new GrypeVulnAnalyzerConfigV1()
                        .withEnabled(false)
                        .withIgnoreUnfixed(false),
                config -> {
                    if (!config.isEnabled()) {
                        return;
                    }
                    if (config.getApiUrl() == null) {
                        throw new InvalidRuntimeConfigException("No API URL provided");
                    }
                });
    }

    @Override
    public ExtensionTestResult test(@Nullable RuntimeConfig runtimeConfig) {
        final var result = ExtensionTestResult.ofChecks("connectivity");

        if (!(runtimeConfig instanceof GrypeVulnAnalyzerConfigV1 config)) {
            return result.fail("connectivity", "No runtime config provided");
        }
        if (!config.isEnabled()) {
            return result.fail("connectivity", "Analyzer is disabled");
        }
        if (config.getApiUrl() == null) {
            return result.fail("connectivity", "No API URL provided");
        }

        requireNonNull(httpClient, "Factory was not initialized");

        final String url = "%s/v1/health".formatted(config.getApiUrl().toString().replaceAll("/+$", ""));
        final var requestBuilder = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Accept", "application/json")
                .timeout(TEST_REQUEST_TIMEOUT)
                .GET();
        if (config.getApiToken() != null) {
            requestBuilder.header("Authorization", "Bearer " + config.getApiToken());
        }

        final HttpResponse<Void> response;
        try {
            response = httpClient.send(requestBuilder.build(), HttpResponse.BodyHandlers.discarding());
        } catch (IOException e) {
            return result.fail("connectivity", "Health check request to %s failed: %s"
                    .formatted(url, e.getMessage()));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return result.fail("connectivity", "Health check request to %s was interrupted".formatted(url));
        }

        if (response.statusCode() >= 200 && response.statusCode() < 300) {
            return result.pass("connectivity");
        }

        return result.fail("connectivity", "Health check request to %s failed with status %d"
                .formatted(url, response.statusCode()));
    }
}
