package com.cyber.monitor.service;

import com.cyber.monitor.model.LogDocument;
import com.cyber.monitor.model.ThreatAlert;
import com.cyber.monitor.repository.ThreatRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class AnomalyDetectionService {

    private static final Logger logger = LoggerFactory.getLogger(AnomalyDetectionService.class);

    @Autowired
    private ThreatRepository threatRepository;

    // Sliding window maps
    private final Map<String, List<Instant>> loginFailures = new ConcurrentHashMap<>();
    private final Map<String, List<Instant>> ipRequests = new ConcurrentHashMap<>();
    private final Map<String, List<Instant>> unauthorizedAccess = new ConcurrentHashMap<>();
    private final List<Instant> systemErrors = Collections.synchronizedList(new ArrayList<>());

    // Cooldown tracking (Alert Type + Key -> Last Alert Timestamp) to prevent spamming
    private final Map<String, Instant> alertCooldowns = new ConcurrentHashMap<>();
    private static final long COOLDOWN_SECONDS = 15; // 15 seconds cooldown for duplicate alerts

    public void analyzeLog(LogDocument log) {
        if (log == null) return;

        Instant logTime = log.getTimestamp() != null ? log.getTimestamp() : Instant.now();
        String username = log.getUsername();
        String ipAddress = log.getIpAddress();
        String eventType = log.getEventType();

        // 1. IP Flooding check (DDoS / Anomaly request frequency)
        if (ipAddress != null && !ipAddress.isEmpty()) {
            checkIpFlooding(ipAddress, logTime, log.getId());
        }

        // 2. Brute Force Login Check
        if ("LOGIN_FAILURE".equalsIgnoreCase(eventType) && username != null && !username.isEmpty()) {
            checkBruteForce(username, ipAddress, logTime, log.getId());
        }

        // 3. Unauthorized Access Spike Check
        if ("UNAUTHORIZED_ACCESS".equalsIgnoreCase(eventType) && ipAddress != null && !ipAddress.isEmpty()) {
            checkUnauthorizedAccess(ipAddress, username, logTime, log.getId());
        }

        // 4. System Error Loop Check
        if ("SYSTEM_ERROR".equalsIgnoreCase(eventType)) {
            checkSystemErrorLoop(logTime, log.getId());
        }
    }

    private synchronized void checkBruteForce(String username, String ipAddress, Instant logTime, String logId) {
        List<Instant> timestamps = loginFailures.computeIfAbsent(username, k -> new ArrayList<>());
        Instant cutoff = logTime.minusSeconds(60); // 1 minute window
        timestamps.removeIf(t -> t.isBefore(cutoff));
        timestamps.add(logTime);

        if (timestamps.size() >= 5) {
            String cooldownKey = "BRUTE_FORCE_" + username;
            if (isCooldownExpired(cooldownKey, logTime)) {
                logger.warn("SUSPICIOUS: Brute Force Login Attempt detected for user: {}", username);
                
                ThreatAlert alert = new ThreatAlert();
                alert.setId(UUID.randomUUID().toString());
                alert.setTimestamp(logTime);
                alert.setThreatType("BRUTE_FORCE_ATTEMPT");
                alert.setSeverity("HIGH");
                alert.setDetails("User " + username + " failed login " + timestamps.size() + " times within 60 seconds.");
                alert.setSourceIp(ipAddress);
                alert.setAffectedUser(username);
                alert.setRelatedLogIds(Collections.singletonList(logId));

                threatRepository.save(alert);
                alertCooldowns.put(cooldownKey, logTime);
            }
        }
    }

    private synchronized void checkIpFlooding(String ipAddress, Instant logTime, String logId) {
        List<Instant> timestamps = ipRequests.computeIfAbsent(ipAddress, k -> new ArrayList<>());
        Instant cutoff = logTime.minusSeconds(10); // 10 seconds window
        timestamps.removeIf(t -> t.isBefore(cutoff));
        timestamps.add(logTime);

        if (timestamps.size() >= 100) {
            String cooldownKey = "IP_FLOOD_" + ipAddress;
            if (isCooldownExpired(cooldownKey, logTime)) {
                logger.warn("SUSPICIOUS: High traffic frequency (DDoS potential) from IP: {}", ipAddress);

                ThreatAlert alert = new ThreatAlert();
                alert.setId(UUID.randomUUID().toString());
                alert.setTimestamp(logTime);
                alert.setThreatType("SUSPICIOUS_IP_ACTIVITY");
                alert.setSeverity("HIGH");
                alert.setDetails("IP " + ipAddress + " made " + timestamps.size() + " requests within 10 seconds.");
                alert.setSourceIp(ipAddress);
                alert.setRelatedLogIds(Collections.singletonList(logId));

                threatRepository.save(alert);
                alertCooldowns.put(cooldownKey, logTime);
            }
        }
    }

    private synchronized void checkUnauthorizedAccess(String ipAddress, String username, Instant logTime, String logId) {
        List<Instant> timestamps = unauthorizedAccess.computeIfAbsent(ipAddress, k -> new ArrayList<>());
        Instant cutoff = logTime.minusSeconds(60); // 1 minute window
        timestamps.removeIf(t -> t.isBefore(cutoff));
        timestamps.add(logTime);

        if (timestamps.size() >= 3) {
            String cooldownKey = "UNAUTHORIZED_SPIKE_" + ipAddress;
            if (isCooldownExpired(cooldownKey, logTime)) {
                logger.warn("SUSPICIOUS: Multiple unauthorized access attempts from IP: {}", ipAddress);

                ThreatAlert alert = new ThreatAlert();
                alert.setId(UUID.randomUUID().toString());
                alert.setTimestamp(logTime);
                alert.setThreatType("UNAUTHORIZED_ACCESS_SPIKE");
                alert.setSeverity("CRITICAL");
                alert.setDetails("IP " + ipAddress + " triggered " + timestamps.size() + " unauthorized access events within 60 seconds.");
                alert.setSourceIp(ipAddress);
                alert.setAffectedUser(username);
                alert.setRelatedLogIds(Collections.singletonList(logId));

                threatRepository.save(alert);
                alertCooldowns.put(cooldownKey, logTime);
            }
        }
    }

    private void checkSystemErrorLoop(Instant logTime, String logId) {
        synchronized (systemErrors) {
            Instant cutoff = logTime.minusSeconds(60); // 1 minute window
            systemErrors.removeIf(t -> t.isBefore(cutoff));
            systemErrors.add(logTime);

            if (systemErrors.size() >= 10) {
                String cooldownKey = "SYSTEM_ERROR_LOOP";
                if (isCooldownExpired(cooldownKey, logTime)) {
                    logger.warn("SUSPICIOUS: High frequency of system errors detected!");

                    ThreatAlert alert = new ThreatAlert();
                    alert.setId(UUID.randomUUID().toString());
                    alert.setTimestamp(logTime);
                    alert.setThreatType("SYSTEM_FAILURE_LOOP");
                    alert.setSeverity("HIGH");
                    alert.setDetails("System generated " + systemErrors.size() + " errors within 60 seconds.");
                    alert.setRelatedLogIds(Collections.singletonList(logId));

                    threatRepository.save(alert);
                    alertCooldowns.put(cooldownKey, logTime);
                }
            }
        }
    }

    private boolean isCooldownExpired(String key, Instant now) {
        Instant lastAlert = alertCooldowns.get(key);
        if (lastAlert == null) return true;
        return now.isAfter(lastAlert.plusSeconds(COOLDOWN_SECONDS));
    }

    public void clearState() {
        loginFailures.clear();
        ipRequests.clear();
        unauthorizedAccess.clear();
        systemErrors.clear();
        alertCooldowns.clear();
    }
}
