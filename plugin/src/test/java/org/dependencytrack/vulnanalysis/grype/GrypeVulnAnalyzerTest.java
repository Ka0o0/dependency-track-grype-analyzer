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

import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.stubbing.ServeEvent;
import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import com.google.protobuf.util.JsonFormat;
import org.cyclonedx.proto.v1_7.Bom;
import org.cyclonedx.proto.v1_7.Component;
import org.cyclonedx.proto.v1_7.Property;
import org.dependencytrack.vulnanalysis.api.RetryableVulnAnalysisException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.UncheckedIOException;
import java.net.http.HttpClient;
import java.util.List;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.any;
import static com.github.tomakehurst.wiremock.client.WireMock.anyUrl;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.equalToJson;
import static com.github.tomakehurst.wiremock.client.WireMock.exactly;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.verify;
import static com.github.tomakehurst.wiremock.http.Fault.CONNECTION_RESET_BY_PEER;
import static net.javacrumbs.jsonunit.assertj.JsonAssertions.assertThatJson;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.cyclonedx.proto.v1_7.Classification.CLASSIFICATION_LIBRARY;
import static org.cyclonedx.proto.v1_7.Classification.CLASSIFICATION_OPERATING_SYSTEM;

@WireMockTest
class GrypeVulnAnalyzerTest {

    private static final String SCAN_RESPONSE_WITH_FINDINGS = /* language=JSON */ """
            {
              "findings": [
                {
                  "bomRef": "1",
                  "vulnerabilityId": "CVE-2022-40152",
                  "purl": "pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0",
                  "severity": "Medium",
                  "cvss": [
                    {
                      "version": "3.1",
                      "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H",
                      "score": 6.5,
                      "source": "nvd"
                    },
                    {
                      "version": "4.0",
                      "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
                      "score": 7.1,
                      "source": "ghsa"
                    }
                  ],
                  "fixedVersion": "6.4.0",
                  "fixState": "fixed",
                  "description": "Those using Woodstox to parse XML data may be vulnerable to Denial of Service attacks (DOS) if DTD support is enabled.",
                  "references": [
                    "https://access.redhat.com/security/cve/CVE-2022-40152",
                    "https://bugs.chromium.org/p/oss-fuzz/issues/detail?id=47434"
                  ],
                  "cwe": ["CWE-787", "CWE-121"],
                  "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2022-40152"
                }
              ]
            }
            """;

    private GrypeVulnAnalyzer analyzer;

    @BeforeEach
    void beforeEach(WireMockRuntimeInfo wmRuntimeInfo) {
        analyzer = new GrypeVulnAnalyzer(
                HttpClient.newHttpClient(), wmRuntimeInfo.getHttpBaseUrl(), "token", false);
    }

    @Test
    void testAnalyzeWithVulnerabilities() throws Exception {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody(SCAN_RESPONSE_WITH_FINDINGS)));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("woodstox-core")
                        .setGroup("com.fasterxml.woodstox")
                        .setVersion("5.0.0")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0?foo=bar#baz")
                        .setType(CLASSIFICATION_LIBRARY)
                        .setCpe("cpe:2.3:a:fasterxml:woodstox-core:5.0.0:*:*:*:*:*:*:*")
                        .addProperties(Property.newBuilder()
                                .setName("some:property")
                                .setValue("some-value")
                                .build())
                        .build())
                .build();

        final Bom vdr = analyzer.analyze(bom);
        assertThatJson(JsonFormat.printer().print(vdr)).isEqualTo(/* language=JSON */ """
                {
                  "vulnerabilities": [
                    {
                      "id": "CVE-2022-40152",
                      "source": {
                        "name": "grype"
                      },
                      "ratings": [
                        {
                          "source": {
                            "name": "nvd"
                          },
                          "score": 6.5,
                          "method": "SCORE_METHOD_CVSSV31",
                          "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"
                        },
                        {
                          "source": {
                            "name": "ghsa"
                          },
                          "score": 7.1,
                          "method": "SCORE_METHOD_CVSSV4",
                          "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"
                        },
                        {
                          "severity": "SEVERITY_MEDIUM"
                        }
                      ],
                      "cwes": [
                        787,
                        121
                      ],
                      "description": "Those using Woodstox to parse XML data may be vulnerable to Denial of Service attacks (DOS) if DTD support is enabled.",
                      "advisories": [
                        {
                          "url": "https://access.redhat.com/security/cve/CVE-2022-40152"
                        },
                        {
                          "url": "https://bugs.chromium.org/p/oss-fuzz/issues/detail?id=47434"
                        },
                        {
                          "url": "https://nvd.nist.gov/vuln/detail/CVE-2022-40152"
                        }
                      ],
                      "affects": [
                        {
                          "ref": "1"
                        }
                      ],
                      "properties": [
                        {
                          "name": "dependency-track:vuln:patched-versions",
                          "value": "6.4.0"
                        },
                        {
                          "name": "dependency-track:vuln:reference-url",
                          "value": "https://nvd.nist.gov/vuln/detail/CVE-2022-40152"
                        }
                      ]
                    }
                  ]
                }
                """);

        verify(postRequestedFor(urlPathEqualTo("/v1/scans"))
                .withHeader("Authorization", equalTo("Bearer token"))
                .withHeader("Accept", equalTo("application/json"))
                .withHeader("Content-Type", equalTo("application/json"))
                .withRequestBody(equalToJson(/* language=JSON */ """
                        {
                          "packages": [
                            {
                              "bomRef": "1",
                              "purl": "pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0?foo=bar#baz",
                              "name": "woodstox-core",
                              "version": "5.0.0",
                              "type": "maven",
                              "cpe": "cpe:2.3:a:fasterxml:woodstox-core:5.0.0:*:*:*:*:*:*:*",
                              "properties": {
                                "some:property": "some-value"
                              }
                            }
                          ],
                          "options": {
                            "ignoreUnfixed": false
                          }
                        }
                        """)));
    }

    @Test
    void testAnalyzeWithNoVulnerabilities() throws Exception {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"findings\": []}")));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("woodstox-core")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        final Bom vdr = analyzer.analyze(bom);
        assertThat(vdr).isEqualTo(Bom.getDefaultInstance());

        verify(postRequestedFor(urlPathEqualTo("/v1/scans")));
    }

    @Test
    void testAnalyzeWithNoAnalyzableComponents() throws Exception {
        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("woodstox-core")
                        .setVersion("5.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        final Bom vdr = analyzer.analyze(bom);
        assertThat(vdr).isEqualTo(Bom.getDefaultInstance());

        verify(exactly(0), postRequestedFor(urlPathEqualTo("/v1/scans")));
    }

    @Test
    void testAnalyzeSkipsInternalComponents() throws Exception {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"findings\": []}")));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("acme-internal")
                        .setVersion("1.0.0")
                        .setPurl("pkg:maven/com.acme/acme-internal@1.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .addProperties(Property.newBuilder()
                                .setName("dependencytrack:internal:is-internal-component")
                                .setValue("true")
                                .build())
                        .build())
                .addComponents(Component.newBuilder()
                        .setBomRef("2")
                        .setName("woodstox-core")
                        .setVersion("5.0.0")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThat(analyzer.analyze(bom)).isEqualTo(Bom.getDefaultInstance());

        final List<ServeEvent> serveEvents = WireMock.getAllServeEvents();
        assertThat(serveEvents).hasSize(1);
        final String requestBody = serveEvents.getFirst().getRequest().getBodyAsString();
        assertThat(requestBody).doesNotContain("acme-internal");
        assertThat(requestBody).contains("woodstox-core");
    }

    @Test
    void testAnalyzeSkipsComponentsWithPurlWithoutVersion() throws Exception {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"findings\": []}")));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("woodstox-core")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThat(analyzer.analyze(bom)).isEqualTo(Bom.getDefaultInstance());

        verify(exactly(0), postRequestedFor(urlPathEqualTo("/v1/scans")));
    }

    @Test
    void testAnalyzeMapsOsComponents() throws Exception {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"findings\": []}")));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("alpine")
                        .setVersion("3.20")
                        .setType(CLASSIFICATION_OPERATING_SYSTEM)
                        .build())
                .addComponents(Component.newBuilder()
                        .setBomRef("2")
                        .setName("woodstox-core")
                        .setVersion("5.0.0")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThat(analyzer.analyze(bom)).isEqualTo(Bom.getDefaultInstance());

        final List<ServeEvent> serveEvents = WireMock.getAllServeEvents();
        assertThat(serveEvents).hasSize(1);
        assertThatJson(serveEvents.getFirst().getRequest().getBodyAsString())
                .node("os").isEqualTo(/* language=JSON */ """
                        {
                          "family": "alpine",
                          "name": "3.20"
                        }
                        """);
    }

    @Test
    void testAnalyzeDerivesOsFromPurlDistroQualifier(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"findings\": []}")));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("kernel")
                        .setVersion("7.3.3-300.fc45")
                        .setPurl("pkg:rpm/fedora/kernel@7.3.3-300.fc45?distro=fedora-45")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThat(analyzer.analyze(bom)).isEqualTo(Bom.getDefaultInstance());

        final List<ServeEvent> serveEvents = WireMock.getAllServeEvents();
        assertThat(serveEvents).hasSize(1);
        assertThatJson(serveEvents.getFirst().getRequest().getBodyAsString())
                .node("os").isEqualTo(/* language=JSON */ """
                        {
                          "family": "fedora",
                          "name": "45"
                        }
                        """);
    }

    @Test
    void testAnalyzeSendsExplicitGrypeMetadata(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"findings\": []}")));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("kernel-core")
                        .setVersion("7.3.3-300.fc45")
                        .setPurl("pkg:rpm/fedora/kernel-core@7.3.3-300.fc45?arch=x86_64&distro=fedora-45&epoch=1&sourcerpm=kernel-7.3.3-300.fc45.src.rpm")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThat(analyzer.analyze(bom)).isEqualTo(Bom.getDefaultInstance());

        final String requestBody = WireMock.getAllServeEvents().getFirst().getRequest().getBodyAsString();
        assertThatJson(requestBody).node("os").isEqualTo(/* language=JSON */ """
                {
                  "family": "fedora",
                  "name": "45"
                }
                """);
        assertThatJson(requestBody).node("packages[0].epoch").isEqualTo(1);
        assertThatJson(requestBody).node("packages[0].distro").isEqualTo(/* language=JSON */ """
                {
                  "family": "fedora",
                  "name": "45"
                }
                """);
        assertThatJson(requestBody).node("packages[0].upstreams[0]").isEqualTo(/* language=JSON */ """
                {
                  "name": "kernel",
                  "version": "7.3.3-300.fc45"
                }
                """);
    }

    @Test
    void testAnalyzeSendsFullGoModuleName(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"findings\": []}")));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("consul")
                        .setVersion("1.19.0")
                        .setPurl("pkg:golang/github.com/hashicorp/consul@1.19.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThat(analyzer.analyze(bom)).isEqualTo(Bom.getDefaultInstance());

        final String requestBody = WireMock.getAllServeEvents().getFirst().getRequest().getBodyAsString();
        assertThatJson(requestBody).node("packages[0].name").isEqualTo("github.com/hashicorp/consul");
    }

    @Test
    void testAnalyzeRespectsIgnoreUnfixedOption(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"findings\": []}")));

        final var analyzerWithIgnoreUnfixed = new GrypeVulnAnalyzer(
                HttpClient.newHttpClient(), wmRuntimeInfo.getHttpBaseUrl(), null, true);

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("woodstox-core")
                        .setVersion("5.0.0")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThat(analyzerWithIgnoreUnfixed.analyze(bom)).isEqualTo(Bom.getDefaultInstance());

        final List<ServeEvent> serveEvents = WireMock.getAllServeEvents();
        assertThat(serveEvents).hasSize(1);
        assertThatJson(serveEvents.getFirst().getRequest().getBodyAsString())
                .node("options.ignoreUnfixed").isEqualTo(true);
        // No token configured, so no Authorization header must be sent.
        assertThat(serveEvents.getFirst().getRequest().getHeader("Authorization")).isNull();
    }

    @Test
    void testAnalyzeWithConnectionError() {
        stubFor(any(anyUrl()).willReturn(aResponse().withFault(CONNECTION_RESET_BY_PEER)));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("woodstox-core")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThatThrownBy(() -> analyzer.analyze(bom))
                .isInstanceOf(RetryableVulnAnalysisException.class)
                .hasMessageContaining("Grype API request");
    }

    @Test
    void testAnalyzeWithRateLimiting() {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse().withStatus(429)));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("woodstox-core")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThatThrownBy(() -> analyzer.analyze(bom))
                .isInstanceOf(RetryableVulnAnalysisException.class)
                .hasMessageContaining("Rate limited");
    }

    @Test
    void testAnalyzeWithServiceUnavailable() {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse().withStatus(503)));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("woodstox-core")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThatThrownBy(() -> analyzer.analyze(bom))
                .isInstanceOf(RetryableVulnAnalysisException.class)
                .hasMessageContaining("Server error 503");
    }

    @Test
    void testAnalyzeWithUnauthorized() {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse().withStatus(401)));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("woodstox-core")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThatThrownBy(() -> analyzer.analyze(bom))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("status 401");
    }

    @Test
    void testAnalyzeWithInternalServerError() {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse().withStatus(500)));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("woodstox-core")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThatThrownBy(() -> analyzer.analyze(bom))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("status 500");
    }

    @Test
    void testAnalyzeWithInvalidJsonResponse() {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody("not json")));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("woodstox-core")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThatThrownBy(() -> analyzer.analyze(bom))
                .isInstanceOf(UncheckedIOException.class)
                .hasMessageContaining("Failed to parse scan response");
    }

    @Test
    void testAnalyzeDeduplicatesVulnerabilitiesByBomRef() throws Exception {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody(/* language=JSON */ """
                                {
                                  "findings": [
                                    {
                                      "bomRef": "1",
                                      "vulnerabilityId": "CVE-2022-40152",
                                      "severity": "Medium"
                                    },
                                    {
                                      "bomRef": "2",
                                      "vulnerabilityId": "CVE-2022-40152",
                                      "severity": "Medium"
                                    }
                                  ]
                                }
                                """)));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("woodstox-core")
                        .setVersion("5.0.0")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .addComponents(Component.newBuilder()
                        .setBomRef("2")
                        .setName("woodstox-core")
                        .setVersion("6.0.0")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@6.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        final Bom vdr = analyzer.analyze(bom);
        assertThatJson(JsonFormat.printer().print(vdr)).isEqualTo(/* language=JSON */ """
                {
                  "vulnerabilities": [
                    {
                      "id": "CVE-2022-40152",
                      "source": {
                        "name": "grype"
                      },
                      "ratings": [
                        {
                          "severity": "SEVERITY_MEDIUM"
                        }
                      ],
                      "affects": [
                        {
                          "ref": "1"
                        },
                        {
                          "ref": "2"
                        }
                      ]
                    }
                  ]
                }
                """);
    }

    @Test
    void testAnalyzeSkipsFindingWithoutBomRef() throws Exception {
        stubFor(post(urlPathEqualTo("/v1/scans"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody(/* language=JSON */ """
                                {
                                  "findings": [
                                    {
                                      "vulnerabilityId": "CVE-2022-40152",
                                      "severity": "Medium"
                                    }
                                  ]
                                }
                                """)));

        final Bom bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("woodstox-core")
                        .setVersion("5.0.0")
                        .setPurl("pkg:maven/com.fasterxml.woodstox/woodstox-core@5.0.0")
                        .setType(CLASSIFICATION_LIBRARY)
                        .build())
                .build();

        assertThat(analyzer.analyze(bom)).isEqualTo(Bom.getDefaultInstance());
    }
}
