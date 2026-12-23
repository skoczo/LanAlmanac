package com.gnm.validation;

import jakarta.validation.ConstraintViolationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.ExceptionMapper;
import jakarta.ws.rs.ext.Provider;
import java.util.List;

@Provider
public class ConstraintViolationExceptionMapper
        implements ExceptionMapper<ConstraintViolationException> {

    @Override
    public Response toResponse(ConstraintViolationException exception) {
        List<ProblemDetail.FieldViolation> violations =
                exception.getConstraintViolations().stream()
                        .map(
                                v ->
                                        new ProblemDetail.FieldViolation(
                                                v.getPropertyPath().toString(), v.getMessage()))
                        .toList();
        return Response.status(Response.Status.BAD_REQUEST)
                .type(MediaType.valueOf(ProblemDetail.PROBLEM_MEDIA_TYPE))
                .entity(ProblemDetail.validation(violations))
                .build();
    }
}
