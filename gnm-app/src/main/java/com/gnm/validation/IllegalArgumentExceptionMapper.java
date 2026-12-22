package com.gnm.validation;

import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.ExceptionMapper;
import jakarta.ws.rs.ext.Provider;

@Provider
public class IllegalArgumentExceptionMapper implements ExceptionMapper<IllegalArgumentException> {

    @Override
    public Response toResponse(IllegalArgumentException exception) {
        String safeMsg =
                exception.getMessage() != null && !exception.getMessage().isBlank()
                        ? exception.getMessage()
                        : "Invalid request parameter";
        return Response.status(Response.Status.BAD_REQUEST)
                .type(MediaType.valueOf(ProblemDetail.PROBLEM_MEDIA_TYPE))
                .entity(ProblemDetail.of(400, "Invalid Argument", safeMsg))
                .build();
    }
}
