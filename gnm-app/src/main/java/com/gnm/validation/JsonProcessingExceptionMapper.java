package com.gnm.validation;

import com.fasterxml.jackson.core.JacksonException;
import com.fasterxml.jackson.core.JsonParseException;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.exc.InvalidFormatException;
import com.fasterxml.jackson.databind.exc.MismatchedInputException;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.jboss.resteasy.reactive.server.ServerExceptionMapper;

/** Overrides default Quarkus Jackson mappers so malformed/wrong-type JSON yields RFC 7807 JSON. */
public class JsonProcessingExceptionMapper {

    private static final int TOP_PRIORITY = 1;

    @ServerExceptionMapper(priority = TOP_PRIORITY)
    public Response handleJackson(JacksonException exception) {
        return problemBadRequest();
    }

    @ServerExceptionMapper(priority = TOP_PRIORITY)
    public Response handleJsonProcessing(JsonProcessingException exception) {
        return problemBadRequest();
    }

    @ServerExceptionMapper(priority = TOP_PRIORITY)
    public Response handleJsonParse(JsonParseException exception) {
        return problemBadRequest();
    }

    @ServerExceptionMapper(priority = TOP_PRIORITY)
    public Response handleMismatchedInput(MismatchedInputException exception) {
        return problemBadRequest();
    }

    @ServerExceptionMapper(priority = TOP_PRIORITY)
    public Response handleInvalidFormat(InvalidFormatException exception) {
        return problemBadRequest();
    }

    @ServerExceptionMapper(priority = TOP_PRIORITY)
    public Response handleBadRequest(BadRequestException exception) {
        if (exception.getCause() instanceof JacksonException
                || exception.getResponse() == null
                || !exception.getResponse().hasEntity()) {
            return problemBadRequest();
        }
        return exception.getResponse();
    }

    @ServerExceptionMapper(priority = TOP_PRIORITY)
    public Response handleWebApplication(WebApplicationException exception) {
        if (exception.getCause() instanceof JacksonException
                || (exception.getResponse() != null
                        && exception.getResponse().getStatus() == 400
                        && !exception.getResponse().hasEntity())) {
            return problemBadRequest();
        }
        return exception.getResponse();
    }

    private static Response problemBadRequest() {
        return Response.status(Response.Status.BAD_REQUEST)
                .type(MediaType.valueOf(ProblemDetail.PROBLEM_MEDIA_TYPE))
                .entity(
                        ProblemDetail.of(
                                400, "Malformed Request", "Malformed or invalid JSON payload"))
                .build();
    }
}
