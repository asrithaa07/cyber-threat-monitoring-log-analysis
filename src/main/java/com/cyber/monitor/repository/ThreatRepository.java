package com.cyber.monitor.repository;

import com.cyber.monitor.model.ThreatAlert;
import org.springframework.data.elasticsearch.repository.ElasticsearchRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface ThreatRepository extends ElasticsearchRepository<ThreatAlert, String> {

    List<ThreatAlert> findByThreatType(String threatType);

    List<ThreatAlert> findBySourceIp(String sourceIp);

    List<ThreatAlert> findByAffectedUser(String affectedUser);
}
