package com.phishguard.controller;

import com.phishguard.service.RateLimiterService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;

import java.net.IDN;
import java.net.InetAddress;
import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

/**
 * Standalone VirusTotal Domain Intelligence Controller.
 * Proxies validated domain lookups to the PhishSense AI service (/virustotal/domain),
 * reusing existing rate limiting and server-side VIRUSTOTAL_API_KEY protection.
 */
@RestController
@RequestMapping("/api/virustotal")
@Slf4j
public class VirusTotalController {

    private static final Pattern DOMAIN_LABEL_PATTERN =
            Pattern.compile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$");
    private static final Pattern IPV4_LITERAL_PATTERN =
            Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");

    private final RateLimiterService rateLimiterService;
    private final WebClient.Builder webClientBuilder;
    private final String aiServiceUrl;
    private final String aiInternalAuthToken;

    public VirusTotalController(
            RateLimiterService rateLimiterService,
            WebClient.Builder webClientBuilder,
            String configuredAiUrl) {
        this(rateLimiterService, webClientBuilder, configuredAiUrl, "");
    }

    @Autowired
    public VirusTotalController(
            RateLimiterService rateLimiterService,
            WebClient.Builder webClientBuilder,
            @Value("${ai.service.url:http://127.0.0.1:8000}") String configuredAiUrl,
            @Value("${ai.internal.auth-token:}") String configuredInternalToken) {
        this.rateLimiterService = rateLimiterService;
        this.webClientBuilder = webClientBuilder;
        String envUrl = System.getenv("AI_SERVICE_URL");
        this.aiServiceUrl = (envUrl != null && !envUrl.isBlank()) ? envUrl.trim() : configuredAiUrl;
        String envToken = System.getenv("AI_INTERNAL_AUTH_TOKEN");
        String resolvedToken = (envToken != null && !envToken.isBlank()) ? envToken.trim() : configuredInternalToken;
        this.aiInternalAuthToken = resolvedToken != null ? resolvedToken.trim() : "";
    }

    @PostMapping("/domain")
    public ResponseEntity<Map<String, Object>> lookupDomain(
            @RequestBody(required = false) Map<String, Object> req,
            HttpServletRequest httpReq) {

        String rawInput = req != null && req.get("domain") instanceof String
                ? ((String) req.get("domain")).trim()
                : "";

        String normalizedDomain = normalizeAndValidateDomain(rawInput);
        if (normalizedDomain == null) {
            return ResponseEntity.badRequest().body(Map.of(
                    "status", "INVALID_DOMAIN",
                    "error", "Please enter a valid public domain name (e.g., example.com). Localhost and private IP addresses are rejected.",
                    "details", "Please enter a valid public domain name (e.g., example.com). Localhost and private IP addresses are rejected."
            ));
        }

        String clientIp = getClientIp(httpReq);
        if (!rateLimiterService.allowVirusTotalRequest(clientIp)) {
            long cooldown = rateLimiterService.getRemainingVirusTotalCooldownSeconds(clientIp);
            String msg = "Rate limit reached. Please wait " + (cooldown > 0 ? cooldown : 60) + " seconds before trying again.";
            return ResponseEntity.status(429).body(Map.of(
                    "status", "RATE_LIMITED",
                    "domain", normalizedDomain,
                    "error", msg,
                    "details", msg,
                    "cooldown_seconds", cooldown
            ));
        }

        WebClient client = webClientBuilder.baseUrl(aiServiceUrl).build();
        try {
            WebClient.RequestBodySpec requestSpec = client.post().uri("/virustotal/domain");
            if (!aiInternalAuthToken.isEmpty()) {
                requestSpec = requestSpec.header("X-Internal-Auth", aiInternalAuthToken);
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> report = requestSpec
                    .bodyValue(Map.of("domain", normalizedDomain))
                    .retrieve()
                    .bodyToMono(Map.class)
                    .timeout(Duration.ofSeconds(15))
                    .block();

            if (report != null) {
                return ResponseEntity.ok(report);
            }
        } catch (WebClientResponseException ex) {
            log.warn("AI VirusTotal lookup returned HTTP {} for domain {}", ex.getStatusCode().value(), normalizedDomain);
            if (ex.getStatusCode().value() == 400) {
                return ResponseEntity.badRequest().body(Map.of(
                        "status", "INVALID_DOMAIN",
                        "domain", normalizedDomain,
                        "error", "Invalid public domain name.",
                        "details", "Invalid public domain name."
                ));
            }
            if (ex.getStatusCode().value() == 429) {
                return ResponseEntity.status(429).body(Map.of(
                        "status", "RATE_LIMITED",
                        "domain", normalizedDomain,
                        "error", "VirusTotal rate limit reached. Please try again later.",
                        "details", "VirusTotal rate limit reached. Please try again later."
                ));
            }
        } catch (Exception ex) {
            boolean isTimeout = ex instanceof TimeoutException || (ex.getCause() instanceof TimeoutException);
            log.warn("AI VirusTotal lookup failed for domain {}: {}", normalizedDomain, ex.getMessage());
            if (isTimeout) {
                Map<String, Object> timeoutBody = new LinkedHashMap<>();
                timeoutBody.put("status", "TIMEOUT");
                timeoutBody.put("domain", normalizedDomain);
                timeoutBody.put("details", "The VirusTotal domain lookup timed out. Please try again.");
                return ResponseEntity.ok(timeoutBody);
            }
        }

        Map<String, Object> fallback = new LinkedHashMap<>();
        fallback.put("status", "PROVIDER_ERROR");
        fallback.put("domain", normalizedDomain);
        fallback.put("details", "VirusTotal intelligence service is temporarily unavailable. Please try again shortly.");
        return ResponseEntity.ok(fallback);
    }

    /**
     * Normalizes an input URL or hostname into a clean public domain name.
     * Returns null if empty, malformed, localhost, or a private/internal IP address.
     */
    public static String normalizeAndValidateDomain(String rawInput) {
        if (rawInput == null || rawInput.isBlank()) {
            return null;
        }
        String candidate = rawInput.trim();
        if (candidate.contains(" ") || candidate.contains("\t") || candidate.contains("\n")) {
            return null;
        }

        // Strip trailing/leading quotes if pasted
        if ((candidate.startsWith("\"") && candidate.endsWith("\""))
                || (candidate.startsWith("'") && candidate.endsWith("'"))) {
            if (candidate.length() <= 2) {
                return null;
            }
            candidate = candidate.substring(1, candidate.length() - 1).trim();
        }

        if (!candidate.contains("://")) {
            candidate = "https://" + candidate;
        }

        String host;
        try {
            URI uri = URI.create(candidate);
            host = uri.getHost();
            if (host == null || host.isBlank()) {
                return null;
            }
        } catch (IllegalArgumentException ex) {
            return null;
        }

        host = host.trim().toLowerCase();
        while (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        if (host.startsWith("www.")) {
            host = host.substring(4);
        }

        if (host.isEmpty() || host.length() > 253) {
            return null;
        }

        if (host.equals("localhost") || host.equals("localhost.localdomain")
                || host.endsWith(".localhost") || host.endsWith(".local")
                || host.endsWith(".internal") || host.endsWith(".home.arpa")) {
            return null;
        }

        // Reject IPv4 or IPv6 literals (including loopback, private, link-local)
        if (host.contains(":") || IPV4_LITERAL_PATTERN.matcher(host).matches()) {
            try {
                InetAddress addr = InetAddress.getByName(host);
                if (addr.isAnyLocalAddress() || addr.isLoopbackAddress()
                        || addr.isLinkLocalAddress() || addr.isSiteLocalAddress()
                        || addr.isMulticastAddress()) {
                    return null;
                }
            } catch (Exception ignored) {
                return null;
            }
            // VirusTotal domain lookup requires a domain name rather than a bare IP
            return null;
        }

        String asciiHost;
        try {
            asciiHost = IDN.toASCII(host).toLowerCase();
        } catch (IllegalArgumentException ex) {
            return null;
        }

        String[] labels = asciiHost.split("\\.", -1);
        if (labels.length < 2) {
            return null;
        }
        for (String label : labels) {
            if (!DOMAIN_LABEL_PATTERN.matcher(label).matches()) {
                return null;
            }
        }
        String tld = labels[labels.length - 1];
        if (tld.length() < 2 || tld.chars().allMatch(Character::isDigit)) {
            return null;
        }

        return asciiHost;
    }

    /**
     * Resolves client IP safely via HttpServletRequest.getRemoteAddr().
     * Behind Render's reverse proxy, server.forward-headers-strategy=native ensures
     * Tomcat's RemoteIpValve resolves the real client IP while rejecting spoofed X-Forwarded-For headers.
     */
    private String getClientIp(HttpServletRequest req) {
        if (req == null) return "anonymous";
        String remoteAddr = req.getRemoteAddr();
        return (remoteAddr != null && !remoteAddr.isBlank()) ? remoteAddr.trim() : "anonymous";
    }
}
