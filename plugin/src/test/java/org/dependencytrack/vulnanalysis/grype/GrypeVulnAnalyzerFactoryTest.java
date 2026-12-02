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

import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import org.dependencytrack.plugin.api.ExtensionTestCheck;
import org.dependencytrack.plugin.api.ExtensionTestResult;
import org.dependencytrack.plugin.api.RuntimeConfigurable;
import org.dependencytrack.plugin.api.config.InvalidRuntimeConfigException;
import org.dependencytrack.plugin.api.config.RuntimeConfig;
import org.dependencytrack.plugin.config.RuntimeConfigMapper;
import org.dependencytrack.plugin.testing.AbstractExtensionFactoryTest;
import org.dependencytrack.plugin.testing.ExtensionContextBuilder;
import org.dependencytrack.plugin.testing.MockConfigRegistry;
import org.dependencytrack.vulnanalysis.api.VulnAnalyzer;
import org.dependencytrack.vulnanalysis.api.VulnAnalyzerRequirement;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.util.List;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.verify;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@WireMockTest
class GrypeVulnAnalyzerFactoryTest extends AbstractExtensionFactoryTest<VulnAnalyzer, GrypeVulnAnalyzerFactory> {

    GrypeVulnAnalyzerFactoryTest() {
        super(GrypeVulnAnalyzerFactory.class);
    }

    @Test
    void shouldAcceptConfigWithoutApiToken() {
        // The Grype server does not require a token unless one was configured for it,
        // so a deployment can legitimately have no token to provide.
        final var config = new GrypeVulnAnalyzerConfigV1()
                .withEnabled(true)
                .withApiUrl(URI.create("http://localhost:8080"))
                .withIgnoreUnfixed(false);

        assertThatNoException()
                .isThrownBy(() -> RuntimeConfigMapper.getInstance()
                        .validate(config, ((RuntimeConfigurable) factory).runtimeConfigSpec()));
    }

    @Test
    void shouldRejectEnabledConfigWithoutApiUrl() {
        final var config = new GrypeVulnAnalyzerConfigV1()
                .withEnabled(true);

        assertThatThrownBy(() -> RuntimeConfigMapper.getInstance()
                .validate(config, ((RuntimeConfigurable) factory).runtimeConfigSpec()))
                .isInstanceOf(InvalidRuntimeConfigException.class)
                .hasMessageContaining("No API URL provided");
    }

    @Test
    void shouldAcceptDisabledConfigWithoutApiUrl() {
        final var config = new GrypeVulnAnalyzerConfigV1()
                .withEnabled(false);

        assertThatNoException()
                .isThrownBy(() -> RuntimeConfigMapper.getInstance()
                        .validate(config, ((RuntimeConfigurable) factory).runtimeConfigSpec()));
    }

    @Test
    void testShouldPassWhenHealthCheckSucceeds(WireMockRuntimeInfo wmRuntimeInfo) {
        factory.init(new ExtensionContextBuilder()
                .withHttpClient(HttpClient.newHttpClient())
                .build());

        stubFor(get(urlPathEqualTo("/v1/health"))
                .willReturn(aResponse()
                        .withHeader("Content-Type", "application/json")
                        .withBody("{\"schemaVersion\": \"1\", \"valid\": true}")));

        final RuntimeConfig config = new GrypeVulnAnalyzerConfigV1()
                .withEnabled(true)
                .withApiUrl(URI.create(wmRuntimeInfo.getHttpBaseUrl()))
                .withApiToken("token");

        final ExtensionTestResult result = factory.test(config);

        assertThat(result.isFailed()).isFalse();
        assertThat(result.checks())
                .singleElement()
                .satisfies(check -> {
                    assertThat(check.name()).isEqualTo("connectivity");
                    assertThat(check.status()).isEqualTo(ExtensionTestCheck.Status.PASSED);
                });

        verify(getRequestedFor(urlPathEqualTo("/v1/health"))
                .withHeader("Authorization", com.github.tomakehurst.wiremock.client.WireMock.equalTo("Bearer token")));
    }

    @Test
    void testShouldFailWhenHealthCheckReturnsError(WireMockRuntimeInfo wmRuntimeInfo) {
        factory.init(new ExtensionContextBuilder()
                .withHttpClient(HttpClient.newHttpClient())
                .build());

        stubFor(get(urlPathEqualTo("/v1/health"))
                .willReturn(aResponse().withStatus(503)));

        final RuntimeConfig config = new GrypeVulnAnalyzerConfigV1()
                .withEnabled(true)
                .withApiUrl(URI.create(wmRuntimeInfo.getHttpBaseUrl()));

        final ExtensionTestResult result = factory.test(config);

        assertThat(result.isFailed()).isTrue();
        assertThat(result.checks())
                .singleElement()
                .satisfies(check -> {
                    assertThat(check.name()).isEqualTo("connectivity");
                    assertThat(check.status()).isEqualTo(ExtensionTestCheck.Status.FAILED);
                    assertThat(check.message()).contains("status 503");
                });
    }

    @Test
    void testShouldFailWhenHealthCheckIsUnreachable(WireMockRuntimeInfo wmRuntimeInfo) {
        factory.init(new ExtensionContextBuilder()
                .withHttpClient(HttpClient.newHttpClient())
                .build());

        final RuntimeConfig config = new GrypeVulnAnalyzerConfigV1()
                .withEnabled(true)
                // Port 1 is reserved and unlikely to have anything listening on it.
                .withApiUrl(URI.create("http://localhost:1"));

        final ExtensionTestResult result = factory.test(config);

        assertThat(result.isFailed()).isTrue();
        assertThat(result.checks())
                .singleElement()
                .satisfies(check -> {
                    assertThat(check.name()).isEqualTo("connectivity");
                    assertThat(check.status()).isEqualTo(ExtensionTestCheck.Status.FAILED);
                });
    }

    @Test
    void testShouldFailWithoutConfig() {
        factory.init(new ExtensionContextBuilder()
                .withHttpClient(HttpClient.newHttpClient())
                .build());

        final ExtensionTestResult result = factory.test(null);

        assertThat(result.isFailed()).isTrue();
        assertThat(result.checks())
                .extracting(ExtensionTestCheck::status)
                .containsExactly(ExtensionTestCheck.Status.FAILED);
    }

    @Test
    void testShouldFailForDisabledConfig(WireMockRuntimeInfo wmRuntimeInfo) {
        factory.init(new ExtensionContextBuilder()
                .withHttpClient(HttpClient.newHttpClient())
                .build());

        final RuntimeConfig config = new GrypeVulnAnalyzerConfigV1()
                .withEnabled(false)
                .withApiUrl(URI.create(wmRuntimeInfo.getHttpBaseUrl()));

        final ExtensionTestResult result = factory.test(config);

        assertThat(result.isFailed()).isTrue();
        assertThat(result.checks())
                .extracting(ExtensionTestCheck::message)
                .containsExactly("Analyzer is disabled");
    }

    @Test
    void shouldDeclareAnalyzerRequirements() {
        assertThat(factory.analyzerRequirements()).containsExactlyInAnyOrder(
                VulnAnalyzerRequirement.COMPONENT_PURL,
                VulnAnalyzerRequirement.COMPONENT_TYPE);
    }

    @Test
    void shouldNotBeEnabledByDefault() {
        final var configRegistry = new MockConfigRegistry(
                ((RuntimeConfigurable) factory).runtimeConfigSpec(),
                new GrypeVulnAnalyzerConfigV1().withEnabled(false));
        factory.init(new ExtensionContextBuilder()
                .withConfigRegistry(configRegistry)
                .withHttpClient(HttpClient.newHttpClient())
                .build());

        assertThat(factory.isEnabled()).isFalse();
        assertThatThrownBy(factory::create)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("disabled");
    }

    @Test
    void shouldBeEnabledAndCreateAnalyzerWhenConfigured() {
        final var configRegistry = new MockConfigRegistry(
                ((RuntimeConfigurable) factory).runtimeConfigSpec(),
                new GrypeVulnAnalyzerConfigV1()
                        .withEnabled(true)
                        .withApiUrl(URI.create("http://localhost:8080")));
        factory.init(new ExtensionContextBuilder()
                .withConfigRegistry(configRegistry)
                .withHttpClient(HttpClient.newHttpClient())
                .build());

        assertThat(factory.isEnabled()).isTrue();
        assertThat(factory.create()).isNotNull();
    }
}
