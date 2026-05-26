package com.cyber.monitor.controller;

import com.cyber.monitor.model.LogDocument;
import com.cyber.monitor.model.ThreatAlert;
import com.cyber.monitor.repository.LogRepository;
import com.cyber.monitor.repository.ThreatRepository;
import com.cyber.monitor.service.AnomalyDetectionService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.elasticsearch.core.ElasticsearchOperations;
import org.springframework.data.elasticsearch.core.SearchHit;
import org.springframework.data.elasticsearch.core.SearchHits;
import org.springframework.data.elasticsearch.core.query.Criteria;
import org.springframework.data.elasticsearch.core.query.CriteriaQuery;
import org.springframework.data.elasticsearch.core.query.Query;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api")
public class LogController {

    private static final Logger logger = LoggerFactory.getLogger(LogController.class);

    @Autowired
    private LogRepository logRepository;

    @Autowired
    private ThreatRepository threatRepository;

    @Autowired
    private AnomalyDetectionService anomalyDetectionService;

    @Autowired
    private ElasticsearchOperations elasticsearchOperations;

    // 1. Submit single log
    @PostMapping("/logs")
    public ResponseEntity<LogDocument> ingestLog(@RequestBody LogDocument log) {
        if (log.getId() == null) {
            log.setId(UUID.randomUUID().toString());
        }
        if (log.getTimestamp() == null) {
            log.setTimestamp(Instant.now());
        }
        
        LogDocument savedLog = logRepository.save(log);
        anomalyDetectionService.analyzeLog(savedLog);
        
        return new ResponseEntity<>(savedLog, HttpStatus.CREATED);
    }

    // 2. Submit bulk logs
    @PostMapping("/logs/bulk")
    public ResponseEntity<Map<String, Object>> ingestBulkLogs(@RequestBody List<LogDocument> logs) {
        if (logs == null || logs.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("message", "Log list cannot be empty"));
        }

        List<LogDocument> processedLogs = logs.stream().map(log -> {
            if (log.getId() == null) log.setId(UUID.randomUUID().toString());
            if (log.getTimestamp() == null) log.setTimestamp(Instant.now());
            return log;
        }).collect(Collectors.toList());

        // Save to Elasticsearch in bulk
        Iterable<LogDocument> savedLogs = logRepository.saveAll(processedLogs);

        // Run through threat analyzer
        for (LogDocument log : savedLogs) {
            anomalyDetectionService.analyzeLog(log);
        }

        Map<String, Object> response = new HashMap<>();
        response.put("message", "Bulk logs ingested successfully");
        response.put("count", processedLogs.size());
        return new ResponseEntity<>(response, HttpStatus.CREATED);
    }

    // 3. Retrieve filtered logs
    @GetMapping("/logs")
    public ResponseEntity<List<LogDocument>> getFilteredLogs(
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String eventType,
            @RequestParam(required = false) String username,
            @RequestParam(required = false) String ipAddress,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size) {

        Criteria criteria = null;

        if (severity != null && !severity.trim().isEmpty()) {
            Criteria c = new Criteria("severity").is(severity.trim());
            criteria = (criteria == null) ? c : criteria.and(c);
        }
        if (eventType != null && !eventType.trim().isEmpty()) {
            Criteria c = new Criteria("eventType").is(eventType.trim());
            criteria = (criteria == null) ? c : criteria.and(c);
        }
        if (username != null && !username.trim().isEmpty()) {
            Criteria c = new Criteria("username").is(username.trim());
            criteria = (criteria == null) ? c : criteria.and(c);
        }
        if (ipAddress != null && !ipAddress.trim().isEmpty()) {
            Criteria c = new Criteria("ipAddress").is(ipAddress.trim());
            criteria = (criteria == null) ? c : criteria.and(c);
        }

        Query query;
        if (criteria != null) {
            query = new CriteriaQuery(criteria).setPageable(PageRequest.of(page, size));
        } else {
            query = Query.findAll().setPageable(PageRequest.of(page, size));
        }

        SearchHits<LogDocument> searchHits = elasticsearchOperations.search(query, LogDocument.class);
        List<LogDocument> logs = searchHits.stream()
                .map(SearchHit::getContent)
                .collect(Collectors.toList());

        return ResponseEntity.ok(logs);
    }

    // 4. Fetch logs by severity
    @GetMapping("/logs/severity/{level}")
    public ResponseEntity<List<LogDocument>> getLogsBySeverity(@PathVariable String level) {
        List<LogDocument> logs = logRepository.findBySeverity(level);
        return ResponseEntity.ok(logs);
    }

    // 5. Search logs by keyword
    @GetMapping("/logs/search")
    public ResponseEntity<List<LogDocument>> searchLogs(
            @RequestParam String keyword,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size) {

        Criteria criteria = new Criteria("message").contains(keyword)
                .or(new Criteria("username").contains(keyword))
                .or(new Criteria("ipAddress").contains(keyword))
                .or(new Criteria("eventType").contains(keyword));

        Query query = new CriteriaQuery(criteria).setPageable(PageRequest.of(page, size));
        SearchHits<LogDocument> searchHits = elasticsearchOperations.search(query, LogDocument.class);

        List<LogDocument> logs = searchHits.stream()
                .map(SearchHit::getContent)
                .collect(Collectors.toList());

        return ResponseEntity.ok(logs);
    }

    // 6. Fetch threats / anomalies
    @GetMapping("/threats")
    public ResponseEntity<List<ThreatAlert>> getThreats(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size) {
        
        Iterable<ThreatAlert> threatsIterable = threatRepository.findAll(PageRequest.of(page, size));
        List<ThreatAlert> threats = new ArrayList<>();
        threatsIterable.forEach(threats::add);

        // Sort by timestamp descending
        threats.sort((t1, t2) -> t2.getTimestamp().compareTo(t1.getTimestamp()));

        return ResponseEntity.ok(threats);
    }

    // 7. Simulation Endpoint (Generates 10,000+ logs and triggers anomalies)
    @PostMapping("/logs/simulate")
    public ResponseEntity<Map<String, Object>> runSimulation(@RequestParam(defaultValue = "10000") int count) {
        if (count < 100) {
            return ResponseEntity.badRequest().body(Map.of("message", "Simulate at least 100 logs."));
        }

        logger.info("Starting simulation of {} log events...", count);
        anomalyDetectionService.clearState();

        Random random = new Random();
        List<LogDocument> mockLogs = new ArrayList<>(count);

        String[] normalUsers = {"alice_sec", "bob_dev", "charlie_ops", "diana_hr", "emily_mgmt"};
        String[] normalIps = {"192.168.1.100", "192.168.1.101", "10.0.0.4", "10.0.0.12", "192.168.1.150"};
        String[] endpoints = {"/api/v1/dashboard", "/api/v1/user/profile", "/index.html", "/static/css/main.css", "/api/v1/data/report"};

        // Generate timestamps spread across the last 30 minutes
        Instant now = Instant.now();

        // 1. Generate normal activity logs (95% of logs)
        int normalCount = (int) (count * 0.95);
        for (int i = 0; i < normalCount; i++) {
            LogDocument log = new LogDocument();
            log.setId(UUID.randomUUID().toString());
            log.setTimestamp(now.minusSeconds(random.nextInt(1800))); // last 30 mins
            log.setUsername(normalUsers[random.nextInt(normalUsers.length)]);
            log.setIpAddress(normalIps[random.nextInt(normalIps.length)]);
            log.setEventType("API_ACCESS");
            log.setSeverity("LOW");
            log.setMessage("GET request to " + endpoints[random.nextInt(endpoints.length)] + " returned status 200");
            mockLogs.add(log);
        }

        // 2. Scenario A: Brute Force Login Attack
        // Attacker attempts to login as 'admin' rapidly
        String attackerIp = "203.0.113.5";
        Instant attackTime = now.minusSeconds(300); // 5 mins ago
        for (int i = 0; i < 7; i++) {
            LogDocument log = new LogDocument();
            log.setId(UUID.randomUUID().toString());
            // Incremental timestamps inside 60 seconds
            log.setTimestamp(attackTime.plusSeconds(i * 3));
            log.setUsername("admin");
            log.setIpAddress(attackerIp);
            log.setEventType("LOGIN_FAILURE");
            log.setSeverity("HIGH");
            log.setMessage("Failed login attempt for user admin: invalid credentials");
            mockLogs.add(log);
        }

        // 3. Scenario B: DDoS / Request Flooding Attack
        // Attacker IP sends a huge burst of requests
        String floodIp = "198.51.100.12";
        Instant floodTime = now.minusSeconds(150); // 2.5 mins ago
        for (int i = 0; i < 150; i++) {
            LogDocument log = new LogDocument();
            log.setId(UUID.randomUUID().toString());
            log.setTimestamp(floodTime.plusMillis(i * 20)); // All within 3 seconds
            log.setUsername("anonymous");
            log.setIpAddress(floodIp);
            log.setEventType("API_ACCESS");
            log.setSeverity("LOW");
            log.setMessage("GET request to /api/v1/search?q=" + i + " returned status 200");
            mockLogs.add(log);
        }

        // 4. Scenario C: Unauthorized Access Spike
        // IP tries to access restricted admin panel multiple times
        String restrictedIp = "192.0.2.45";
        Instant restrictTime = now.minusSeconds(450); // 7.5 mins ago
        for (int i = 0; i < 5; i++) {
            LogDocument log = new LogDocument();
            log.setId(UUID.randomUUID().toString());
            log.setTimestamp(restrictTime.plusSeconds(i * 5)); // inside 25 seconds
            log.setUsername("guest_user");
            log.setIpAddress(restrictedIp);
            log.setEventType("UNAUTHORIZED_ACCESS");
            log.setSeverity("CRITICAL");
            log.setMessage("Access denied for user guest_user at resource /api/admin/system-shutdown");
            mockLogs.add(log);
        }

        // 5. Scenario D: System Failure Loop
        // Repeated system errors due to DB outage
        Instant errorTime = now.minusSeconds(600); // 10 mins ago
        for (int i = 0; i < 15; i++) {
            LogDocument log = new LogDocument();
            log.setId(UUID.randomUUID().toString());
            log.setTimestamp(errorTime.plusSeconds(i * 2)); // inside 30 seconds
            log.setUsername("system");
            log.setIpAddress("127.0.0.1");
            log.setEventType("SYSTEM_ERROR");
            log.setSeverity("CRITICAL");
            log.setMessage("Database Connection Pool exhausted: unable to retrieve connection (active=100, idle=0)");
            mockLogs.add(log);
        }

        // Fill up the rest with random low-priority logs if we are still under count
        int currentSize = mockLogs.size();
        if (currentSize < count) {
            for (int i = 0; i < (count - currentSize); i++) {
                LogDocument log = new LogDocument();
                log.setId(UUID.randomUUID().toString());
                log.setTimestamp(now.minusSeconds(random.nextInt(1800)));
                log.setUsername(normalUsers[random.nextInt(normalUsers.length)]);
                log.setIpAddress(normalIps[random.nextInt(normalIps.length)]);
                log.setEventType("API_ACCESS");
                log.setSeverity("LOW");
                log.setMessage("GET request to " + endpoints[random.nextInt(endpoints.length)] + " returned status 200");
                mockLogs.add(log);
            }
        }

        // Sort mock logs by timestamp to process them in chronological order (crucial for sliding window!)
        mockLogs.sort(Comparator.comparing(LogDocument::getTimestamp));

        // Save all mock logs to Elasticsearch
        logRepository.saveAll(mockLogs);

        // Process sequentially to simulate live ingestion and trigger alerts in correct order
        for (LogDocument log : mockLogs) {
            anomalyDetectionService.analyzeLog(log);
        }

        long threatCount = threatRepository.count();

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("status", "success");
        response.put("total_logs_ingested", mockLogs.size());
        response.put("threat_alerts_triggered", threatCount);
        response.put("scenarios_simulated", List.of(
            "Scenario A: Brute Force Login Attack (admin user from 203.0.113.5)",
            "Scenario B: DDoS / Request Flooding (150 requests in 3s from 198.51.100.12)",
            "Scenario C: Unauthorized Access Spike (guest_user accessing shutdown endpoint from 192.0.2.45)",
            "Scenario D: System Failure Loop (DB connection pool exhaustion error loop)"
        ));

        logger.info("Simulation complete. Ingested {} logs, generated {} threat alerts.", mockLogs.size(), threatCount);
        return ResponseEntity.ok(response);
    }
}
