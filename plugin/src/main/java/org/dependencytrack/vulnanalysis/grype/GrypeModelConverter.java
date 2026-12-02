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

import org.cyclonedx.proto.v1_7.Advisory;
import org.cyclonedx.proto.v1_7.Property;
import org.cyclonedx.proto.v1_7.ScoreMethod;
import org.cyclonedx.proto.v1_7.Severity;
import org.cyclonedx.proto.v1_7.Source;
import org.cyclonedx.proto.v1_7.Vulnerability;
import org.cyclonedx.proto.v1_7.VulnerabilityRating;

import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class GrypeModelConverter {

    private static final Pattern CWE_PATTERN = Pattern.compile("CWE-(\\d+)");

    private GrypeModelConverter() {}

    static Vulnerability.Builder convert(GrypeFinding finding) {
        final var vulnBuilder = Vulnerability.newBuilder();

        vulnBuilder.setId(finding.vulnerabilityId());
        vulnBuilder.setSource(Source.newBuilder().setName("grype").build());

        if (finding.cvss() != null) {
            for (final GrypeCvss cvss : finding.cvss()) {
                addRating(vulnBuilder, cvss);
            }
        }

        // Severity
        vulnBuilder.addRatings(VulnerabilityRating.newBuilder()
                .setSeverity(mapSeverity(finding.severity()))
                .build());

        // CWEs
        if (finding.cwe() != null) {
            for (final String cweId : finding.cwe()) {
                final Matcher matcher = CWE_PATTERN.matcher(cweId);
                if (matcher.find()) {
                    vulnBuilder.addCwes(Integer.parseInt(matcher.group(1)));
                }
            }
        }

        // Description
        if (finding.description() != null && !finding.description().isEmpty()) {
            vulnBuilder.setDescription(finding.description());
        }

        // References as advisories
        if (finding.references() != null) {
            for (final String reference : finding.references()) {
                vulnBuilder.addAdvisories(Advisory.newBuilder().setUrl(reference).build());
            }
        }
        if (finding.dataSource() != null && !finding.dataSource().isEmpty()) {
            vulnBuilder.addAdvisories(Advisory.newBuilder().setUrl(finding.dataSource()).build());
        }

        // Fixed version as property
        if (finding.fixedVersion() != null && !finding.fixedVersion().isEmpty()) {
            vulnBuilder.addProperties(Property.newBuilder()
                    .setName("dependency-track:vuln:patched-versions")
                    .setValue(finding.fixedVersion())
                    .build());
        }

        // Data source or first reference URL as property
        final String referenceUrl = firstNonBlank(finding.dataSource(), firstReference(finding.references()));
        if (referenceUrl != null) {
            vulnBuilder.addProperties(Property.newBuilder()
                    .setName("dependency-track:vuln:reference-url")
                    .setValue(referenceUrl)
                    .build());
        }

        return vulnBuilder;
    }

    private static void addRating(Vulnerability.Builder vulnBuilder, GrypeCvss cvss) {
        if (cvss.score() <= 0.0 || cvss.vector() == null || cvss.vector().isEmpty()) {
            return;
        }

        final var ratingBuilder = VulnerabilityRating.newBuilder()
                .setScore(cvss.score())
                .setMethod(mapScoreMethod(cvss.version(), cvss.vector()))
                .setVector(cvss.vector());
        if (cvss.source() != null && !cvss.source().isEmpty()) {
            ratingBuilder.setSource(Source.newBuilder().setName(cvss.source()).build());
        }

        vulnBuilder.addRatings(ratingBuilder.build());
    }

    private static ScoreMethod mapScoreMethod(String version, String vector) {
        if (version != null) {
            switch (version) {
                case "2", "2.0" -> {
                    return ScoreMethod.SCORE_METHOD_CVSSV2;
                }
                case "3", "3.0" -> {
                    return ScoreMethod.SCORE_METHOD_CVSSV3;
                }
                case "3.1" -> {
                    return ScoreMethod.SCORE_METHOD_CVSSV31;
                }
                case "4", "4.0" -> {
                    return ScoreMethod.SCORE_METHOD_CVSSV4;
                }
                default -> {
                    // Fallthrough to vector-based detection.
                }
            }
        }

        if (vector.startsWith("CVSS:3.1/")) {
            return ScoreMethod.SCORE_METHOD_CVSSV31;
        }
        if (vector.startsWith("CVSS:4.0/")) {
            return ScoreMethod.SCORE_METHOD_CVSSV4;
        }

        return ScoreMethod.SCORE_METHOD_OTHER;
    }

    private static Severity mapSeverity(String severity) {
        if (severity == null) {
            return Severity.SEVERITY_UNKNOWN;
        }

        return switch (severity.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> Severity.SEVERITY_CRITICAL;
            case "HIGH" -> Severity.SEVERITY_HIGH;
            case "MEDIUM", "MODERATE" -> Severity.SEVERITY_MEDIUM;
            case "LOW" -> Severity.SEVERITY_LOW;
            case "INFO", "INFORMATIONAL" -> Severity.SEVERITY_INFO;
            case "NONE" -> Severity.SEVERITY_NONE;
            default -> Severity.SEVERITY_UNKNOWN;
        };
    }

    private static String firstReference(List<String> references) {
        if (references == null) {
            return null;
        }
        return references.stream()
                .filter(reference -> reference != null && !reference.isBlank())
                .findFirst()
                .orElse(null);
    }

    private static String firstNonBlank(String first, String second) {
        if (first != null && !first.isBlank()) {
            return first;
        }
        if (second != null && !second.isBlank()) {
            return second;
        }
        return null;
    }
}
