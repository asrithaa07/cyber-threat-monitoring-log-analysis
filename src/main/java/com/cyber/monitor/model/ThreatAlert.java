package com.cyber.monitor.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.elasticsearch.annotations.Document;
import org.springframework.data.elasticsearch.annotations.Field;
import org.springframework.data.elasticsearch.annotations.FieldType;
import org.springframework.data.elasticsearch.annotations.DateFormat;

import java.time.Instant;
import java.util.List;

@Document(indexName = "threats")
public class ThreatAlert {

    @Id
    private String id;

    @Field(type = FieldType.Date, format = DateFormat.date_time)
    private Instant timestamp;

    @Field(type = FieldType.Keyword)
    private String threatType;

    @Field(type = FieldType.Keyword)
    private String severity;

    @Field(type = FieldType.Text)
    private String details;

    @Field(type = FieldType.Keyword)
    private String sourceIp;

    @Field(type = FieldType.Keyword)
    private String affectedUser;

    @Field(type = FieldType.Keyword)
    private List<String> relatedLogIds;

    // Constructors
    public ThreatAlert() {
    }

    public ThreatAlert(String id, Instant timestamp, String threatType, String severity, String details, String sourceIp, String affectedUser, List<String> relatedLogIds) {
        this.id = id;
        this.timestamp = timestamp;
        this.threatType = threatType;
        this.severity = severity;
        this.details = details;
        this.sourceIp = sourceIp;
        this.affectedUser = affectedUser;
        this.relatedLogIds = relatedLogIds;
    }

    // Getters and Setters
    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(Instant timestamp) {
        this.timestamp = timestamp;
    }

    public String getThreatType() {
        return threatType;
    }

    public void setThreatType(String threatType) {
        this.threatType = threatType;
    }

    public String getSeverity() {
        return severity;
    }

    public void setSeverity(String severity) {
        this.severity = severity;
    }

    public String getDetails() {
        return details;
    }

    public void setDetails(String details) {
        this.details = details;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public void setSourceIp(String sourceIp) {
        this.sourceIp = sourceIp;
    }

    public String getAffectedUser() {
        return affectedUser;
    }

    public void setAffectedUser(String affectedUser) {
        this.affectedUser = affectedUser;
    }

    public List<String> getRelatedLogIds() {
        return relatedLogIds;
    }

    public void setRelatedLogIds(List<String> relatedLogIds) {
        this.relatedLogIds = relatedLogIds;
    }
}
