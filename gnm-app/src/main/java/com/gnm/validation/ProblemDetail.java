package com.gnm.validation;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;

/** RFC 7807 Problem Details response body (serialized as application/problem+json). */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ProblemDetail(
        String type,
        String title,
        int status,
        String detail,
        String errorCode,
        List<FieldViolation> errors) {

    public static final String PROBLEM_MEDIA_TYPE = "application/problem+json";

    public record FieldViolation(String field, String message) {}

    public static ProblemDetail of(int status, String title, String detail) {
        return new ProblemDetail("about:blank", title, status, detail, null, null);
    }

    public static ProblemDetail validation(List<FieldViolation> errors) {
        return new ProblemDetail(
                "https://gnm.local/problems/validation-error",
                "Validation Failed",
                400,
                "Request failed validation",
                "VALIDATION_ERROR",
                errors);
    }
}
