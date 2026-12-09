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

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;
import java.util.Map;

/**
 * Jackson model of the Grype scan server API contract.
 *
 * @param packages  Packages to scan.
 * @param os        Operating system the packages belong to, if known.
 * @param options   Scan options.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
record GrypeScanRequest(List<GrypePackage> packages, GrypeOs os, GrypeScanOptions options) {
}

/**
 * @param bomRef     Opaque BOM reference of the component the package was created from.
 *                   Echoed back on every finding for the package.
 * @param purl       Package URL of the package.
 * @param name       Name of the package, without namespace.
 * @param version    Version of the package.
 * @param type       Package URL type of the package (e.g. {@code maven}, {@code npm}).
 * @param cpe        CPE of the component the package was created from, if known.
 * @param epoch      RPM epoch of the package, if known.
 * @param upstreams  Upstream packages this package was built from, if known.
 * @param distro     Distro of the package, if known.
 * @param properties Properties of the component the package was created from.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
record GrypePackage(
        String bomRef,
        String purl,
        String name,
        String version,
        String type,
        String cpe,
        Integer epoch,
        List<GrypeUpstream> upstreams,
        GrypeDistro distro,
        Map<String, String> properties) {
}

/**
 * @param name    Name of the upstream package.
 * @param version Version of the upstream package, if known.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
record GrypeUpstream(String name, String version) {
}

/**
 * @param family Family of the operating system or distro (e.g. {@code alpine}).
 * @param name   Version of the operating system or distro (e.g. {@code 3.20}).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
record GrypeDistro(String family, String name) {
}

/**
 * @param family Family of the operating system (e.g. {@code alpine}).
 * @param name   Version of the operating system (e.g. {@code 3.20}).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
record GrypeOs(String family, String name) {
}

/**
 * @param ignoreUnfixed Whether to ignore vulnerabilities that do not have a fix available.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
record GrypeScanOptions(boolean ignoreUnfixed) {
}

/**
 * @param findings Vulnerabilities found for the scanned packages.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
record GrypeScanResponse(List<GrypeFinding> findings) {
}

/**
 * @param bomRef           Opaque BOM reference of the affected component, as provided in the request.
 * @param vulnerabilityId  Identifier of the vulnerability (e.g. {@code CVE-2024-1234}).
 * @param purl             Package URL of the affected package.
 * @param severity         Severity of the vulnerability (e.g. {@code High}).
 * @param cvss             CVSS scores of the vulnerability, if available.
 * @param fixedVersion     Version the vulnerability was fixed in, if known.
 * @param fixState         State of the fix (e.g. {@code fixed}, {@code unfixed}).
 * @param description      Description of the vulnerability.
 * @param references       URLs with additional information about the vulnerability.
 * @param cwe              CWE identifiers of the vulnerability (e.g. {@code CWE-502}).
 * @param dataSource       URL of the data source the vulnerability was taken from.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
record GrypeFinding(
        String bomRef,
        String vulnerabilityId,
        String purl,
        String severity,
        List<GrypeCvss> cvss,
        String fixedVersion,
        String fixState,
        String description,
        List<String> references,
        List<String> cwe,
        String dataSource) {
}

/**
 * @param version CVSS version (e.g. {@code 3.1}).
 * @param vector  CVSS vector string.
 * @param score   CVSS base score.
 * @param source  Source that calculated the score (e.g. {@code nvd}).
 */
@JsonIgnoreProperties(ignoreUnknown = true)
record GrypeCvss(String version, String vector, double score, String source) {
}
