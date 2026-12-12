package com.phishguard.controller;

import com.phishguard.service.RateLimiterService;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.reactive.function.client.WebClient;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

public class VirusTotalControllerTest {

    private HttpServer mockAiServer;
    private VirusTotalController controller;
    private RateLimiterService rateLimiterService;
    private final AtomicReference<String> nextBody = new AtomicReference<>("{}");
    private final AtomicReference<Integer> nextStatus = new AtomicReference<>(200);
    private final AtomicReference<String> lastReceivedBody = new AtomicReference<>("");
    private final AtomicReference<String> lastInternalAuthHeader = new AtomicReference<>(null);

    @BeforeEach
    void setUp() throws IOException {
        mockAiServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockAiServer.createContext("/virustotal/domain", exchange -> {
            byte[] reqBytes = exchange.getRequestBody().readAllBytes();
            lastReceivedBody.set(new String(reqBytes, StandardCharsets.UTF_8));
            lastInternalAuthHeader.set(exchange.getRequestHeaders().getFirst("X-Internal-Auth"));
            byte[] respBytes = nextBody.get().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(nextStatus.get(), respBytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(respBytes);
            }
        });
        mockAiServer.start();

        int port = mockAiServer.getAddress().getPort();
        rateLimiterService = new RateLimiterService();
        controller = new VirusTotalController(
                rateLimiterService,
                WebClient.builder(),
                "http://127.0.0.1:" + port
        );
    }

    @AfterEach
    void tearDown() {
        if (mockAiServer != null) {
            mockAiServer.stop(0);
        }
    }

    private MockHttpServletRequest mockRequest(String ip) {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr(ip);
        return req;
    }

    @Test
    @DisplayName("Valid domain lookup returns SUCCESS report from AI service")
    void testValidDomainLookupSuccess() {
        nextStatus.set(200);
        nextBody.set("{\"status\":\"SUCCESS\",\"domain\":\"example.com\",\"malicious\":0,\"suspicious\":0,\"harmless\":65,\"undetected\":12,\"total_engines\":77,\"engine_results\":[]}");

        ResponseEntity<Map<String, Object>> resp = controller.lookupDomain(
                Map.of("domain", "example.com"),
                mockRequest("198.51.100.1")
        );

        assertEquals(200, resp.getStatusCode().value());
        assertNotNull(resp.getBody());
        assertEquals("SUCCESS", resp.getBody().get("status"));
        assertEquals("example.com", resp.getBody().get("domain"));
        assertEquals(77, resp.getBody().get("total_engines"));
        assertTrue(lastReceivedBody.get().contains("\"example.com\""));
    }

    @Test
    @DisplayName("Domain normalization strips scheme, www, port, path, and query")
    void testDomainNormalization() {
        nextStatus.set(200);
        nextBody.set("{\"status\":\"SUCCESS\",\"domain\":\"sub.example.com\"}");

        ResponseEntity<Map<String, Object>> resp = controller.lookupDomain(
                Map.of("domain", "https://www.Sub.Example.COM:8443/login?token=secret"),
                mockRequest("198.51.100.2")
        );

        assertEquals(200, resp.getStatusCode().value());
        assertTrue(lastReceivedBody.get().contains("\"sub.example.com\""));
        assertFalse(lastReceivedBody.get().contains("token"));
    }

    @Test
    @DisplayName("Invalid domains are rejected with HTTP 400 INVALID_DOMAIN")
    void testInvalidDomainRejection() {
        String[] invalidInputs = {"", "   ", "notadomain", "bad domain.com", "https://", "123.456"};
        for (String input : invalidInputs) {
            ResponseEntity<Map<String, Object>> resp = controller.lookupDomain(
                    Map.of("domain", input),
                    mockRequest("198.51.100.3")
            );
            assertEquals(400, resp.getStatusCode().value(), "Should reject: " + input);
            assertEquals("INVALID_DOMAIN", resp.getBody().get("status"));
        }
    }

    @Test
    @DisplayName("Localhost and private/internal hosts are rejected with HTTP 400")
    void testPrivateAndInternalHostRejection() {
        String[] blockedHosts = {
                "localhost",
                "http://localhost:8080/admin",
                "127.0.0.1",
                "192.168.1.10",
                "10.0.0.5",
                "service.internal",
                "printer.local",
                "[::1]"
        };
        for (String host : blockedHosts) {
            ResponseEntity<Map<String, Object>> resp = controller.lookupDomain(
                    Map.of("domain", host),
                    mockRequest("198.51.100.4")
            );
            assertEquals(400, resp.getStatusCode().value(), "Should block private/local host: " + host);
            assertEquals("INVALID_DOMAIN", resp.getBody().get("status"));
        }
    }

    @Test
    @DisplayName("NO_REPORT and NOT_CONFIGURED statuses are preserved accurately")
    void testNoReportAndNotConfiguredResponses() {
        nextStatus.set(200);
        nextBody.set("{\"status\":\"NO_REPORT\",\"domain\":\"unseen.example\",\"details\":\"No report\"}");
        ResponseEntity<Map<String, Object>> noRep = controller.lookupDomain(
                Map.of("domain", "unseen.example"),
                mockRequest("198.51.100.5")
        );
        assertEquals(200, noRep.getStatusCode().value());
        assertEquals("NO_REPORT", noRep.getBody().get("status"));

        nextBody.set("{\"status\":\"NOT_CONFIGURED\",\"domain\":\"example.com\",\"details\":\"Missing key\"}");
        ResponseEntity<Map<String, Object>> notCfg = controller.lookupDomain(
                Map.of("domain", "example.com"),
                mockRequest("198.51.100.6")
        );
        assertEquals(200, notCfg.getStatusCode().value());
        assertEquals("NOT_CONFIGURED", notCfg.getBody().get("status"));
    }

    @Test
    @DisplayName("Rate-limit response returns HTTP 429 RATE_LIMITED")
    void testRateLimitHandling() {
        nextStatus.set(429);
        nextBody.set("{\"status\":\"RATE_LIMITED\"}");

        ResponseEntity<Map<String, Object>> upstreamLimit = controller.lookupDomain(
                Map.of("domain", "example.com"),
                mockRequest("198.51.100.7")
        );
        assertEquals(429, upstreamLimit.getStatusCode().value());
        assertEquals("RATE_LIMITED", upstreamLimit.getBody().get("status"));

        // Local per-IP VirusTotal rate limiter (6 requests / 60s)
        // Also verifies spoofing X-Forwarded-For does NOT bypass the limit
        String busyIp = "198.51.100.8";
        nextStatus.set(200);
        nextBody.set("{\"status\":\"SUCCESS\",\"domain\":\"example.com\"}");
        for (int i = 0; i < 6; i++) {
            MockHttpServletRequest req = mockRequest(busyIp);
            req.addHeader("X-Forwarded-For", "203.0.113." + i);
            assertEquals(200, controller.lookupDomain(Map.of("domain", "example.com"), req).getStatusCode().value());
        }
        MockHttpServletRequest seventh = mockRequest(busyIp);
        seventh.addHeader("X-Forwarded-For", "203.0.113.99");
        ResponseEntity<Map<String, Object>> localLimit = controller.lookupDomain(
                Map.of("domain", "example.com"),
                seventh
        );
        assertEquals(429, localLimit.getStatusCode().value());
        assertEquals("RATE_LIMITED", localLimit.getBody().get("status"));
    }

    @Test
    @DisplayName("Forwards X-Internal-Auth header when AI internal auth token is configured")
    void testInternalAuthHeaderForwarded() {
        int port = mockAiServer.getAddress().getPort();
        VirusTotalController authedController = new VirusTotalController(
                new RateLimiterService(),
                WebClient.builder(),
                "http://127.0.0.1:" + port,
                "shared-internal-token-test"
        );
        nextStatus.set(200);
        nextBody.set("{\"status\":\"SUCCESS\",\"domain\":\"example.com\"}");

        ResponseEntity<Map<String, Object>> resp = authedController.lookupDomain(
                Map.of("domain", "example.com"),
                mockRequest("198.51.100.10")
        );
        assertEquals(200, resp.getStatusCode().value());
        assertEquals("shared-internal-token-test", lastInternalAuthHeader.get());
    }

    @Test
    @DisplayName("Provider failure returns PROVIDER_ERROR when AI service is unreachable")
    void testProviderFailureFallback() {
        mockAiServer.stop(0); // Stop mock AI server to simulate connection failure
        ResponseEntity<Map<String, Object>> resp = controller.lookupDomain(
                Map.of("domain", "example.com"),
                mockRequest("198.51.100.9")
        );
        assertEquals(200, resp.getStatusCode().value());
        assertEquals("PROVIDER_ERROR", resp.getBody().get("status"));
    }
}
