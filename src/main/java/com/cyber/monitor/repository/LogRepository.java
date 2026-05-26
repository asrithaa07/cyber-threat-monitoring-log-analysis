package com.cyber.monitor.repository;

import com.cyber.monitor.model.LogDocument;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.elasticsearch.repository.ElasticsearchRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface LogRepository extends ElasticsearchRepository<LogDocument, String> {

    List<LogDocument> findBySeverity(String severity);

    List<LogDocument> findByEventType(String eventType);

    List<LogDocument> findByUsername(String username);

    List<LogDocument> findByIpAddress(String ipAddress);

    Page<LogDocument> findByMessageContainingOrUsernameContainingOrIpAddressContaining(
            String messageKeyword, String usernameKeyword, String ipAddressKeyword, Pageable pageable);
}
