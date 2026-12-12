package com.phishguard.service;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedList;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class RateLimiterService {

    // Key -> list of request timestamps in seconds
    private final Map<String, LinkedList<Long>> otpRequestBuckets = new ConcurrentHashMap<>();
    private final Map<String, LinkedList<Long>> loginAttemptBuckets = new ConcurrentHashMap<>();
    private final Map<String, LinkedList<Long>> scanRequestBuckets = new ConcurrentHashMap<>();
    private final Map<String, LinkedList<Long>> virusTotalRequestBuckets = new ConcurrentHashMap<>();

    // Max 5 OTP requests in 10 minutes (600 seconds)
    private static final int OTP_MAX_REQUESTS = 5;
    private static final long OTP_WINDOW_SECONDS = 600;

    // Max 10 login attempts in 5 minutes (300 seconds) per IP
    private static final int LOGIN_MAX_ATTEMPTS = 10;
    private static final long LOGIN_WINDOW_SECONDS = 300;

    // Max 30 scan requests in 5 minutes (300 seconds) per IP (protects free-tier resources)
    private static final int SCAN_MAX_REQUESTS = 30;
    private static final long SCAN_WINDOW_SECONDS = 300;

    // Max 6 VirusTotal lookups per minute (60 seconds) per IP (protects 4 req/min Public API quota)
    private static final int VT_MAX_REQUESTS = 6;
    private static final long VT_WINDOW_SECONDS = 60;

    public synchronized boolean allowOtpRequest(String identifier) {
        return checkRateLimit(otpRequestBuckets, identifier.toLowerCase(), OTP_MAX_REQUESTS, OTP_WINDOW_SECONDS);
    }

    public synchronized boolean allowLoginAttempt(String ipAddress) {
        return checkRateLimit(loginAttemptBuckets, ipAddress, LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_SECONDS);
    }

    public synchronized boolean allowScanRequest(String ipAddress) {
        String key = (ipAddress == null || ipAddress.isBlank()) ? "anonymous" : ipAddress.trim();
        return checkRateLimit(scanRequestBuckets, key, SCAN_MAX_REQUESTS, SCAN_WINDOW_SECONDS);
    }

    public synchronized boolean allowVirusTotalRequest(String ipAddress) {
        String key = (ipAddress == null || ipAddress.isBlank()) ? "anonymous" : ipAddress.trim();
        return checkRateLimit(virusTotalRequestBuckets, key, VT_MAX_REQUESTS, VT_WINDOW_SECONDS);
    }

    private boolean checkRateLimit(Map<String, LinkedList<Long>> buckets, String key, int maxRequests, long windowSeconds) {
        long now = Instant.now().getEpochSecond();
        LinkedList<Long> timestamps = buckets.computeIfAbsent(key, k -> new LinkedList<>());

        // Prune older than window
        Iterator<Long> it = timestamps.iterator();
        while (it.hasNext()) {
            if (now - it.next() > windowSeconds) {
                it.remove();
            } else {
                break; // LinkedList is ordered
            }
        }

        if (timestamps.size() >= maxRequests) {
            return false;
        }

        timestamps.add(now);
        return true;
    }

    public long getRemainingCooldownSeconds(String identifier) {
        LinkedList<Long> timestamps = otpRequestBuckets.get(identifier.toLowerCase());
        if (timestamps == null || timestamps.size() < OTP_MAX_REQUESTS) {
            return 0;
        }
        long oldestInWindow = timestamps.getFirst();
        long now = Instant.now().getEpochSecond();
        long diff = OTP_WINDOW_SECONDS - (now - oldestInWindow);
        return Math.max(0, diff);
    }

    public long getRemainingScanCooldownSeconds(String ipAddress) {
        String key = (ipAddress == null || ipAddress.isBlank()) ? "anonymous" : ipAddress.trim();
        LinkedList<Long> timestamps = scanRequestBuckets.get(key);
        if (timestamps == null || timestamps.size() < SCAN_MAX_REQUESTS) {
            return 0;
        }
        long oldestInWindow = timestamps.getFirst();
        long now = Instant.now().getEpochSecond();
        long diff = SCAN_WINDOW_SECONDS - (now - oldestInWindow);
        return Math.max(0, diff);
    }

    public long getRemainingVirusTotalCooldownSeconds(String ipAddress) {
        String key = (ipAddress == null || ipAddress.isBlank()) ? "anonymous" : ipAddress.trim();
        LinkedList<Long> timestamps = virusTotalRequestBuckets.get(key);
        if (timestamps == null || timestamps.size() < VT_MAX_REQUESTS) {
            return 0;
        }
        long oldestInWindow = timestamps.getFirst();
        long now = Instant.now().getEpochSecond();
        long diff = VT_WINDOW_SECONDS - (now - oldestInWindow);
        return Math.max(0, diff);
    }
}
