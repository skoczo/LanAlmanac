package com.gnm.validation;

import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.ExceptionMapper;
import jakarta.ws.rs.ext.Provider;
import org.jboss.logging.Logger;

/**
 * Fallback mapper ensuring unexpected internal exceptions never leak stack traces or raw exception
 * messages, while preserving HTTP status codes of JAX-RS {@link WebApplicationException}s.
 */
@Provider
public class UnhandledExceptionMapper implements ExceptionMapper<RuntimeException> {

    private static final Logger LOG = Logger.getLogger(UnhandledExceptionMapper.class);

    @Override
    public Response toResponse(RuntimeException exception) {
        if (exception instanceof WebApplicationException wae) {
            return wae.getResponse();
        }
        LOG.error("Unhandled exception while serving REST request", exception);
        return Response.status(Response.Status.INTERNAL_SERVER_ERROR)
                .type(MediaType.valueOf(ProblemDetail.PROBLEM_MEDIA_TYPE))
                .entity(
                        ProblemDetail.of(
                                500,
                                "Internal Server Error",
                                "An unexpected internal error occurred"))
                .build();
    }
}
