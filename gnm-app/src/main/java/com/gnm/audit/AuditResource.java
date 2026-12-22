package com.gnm.audit;

import com.gnm.audit.AuditDtos.AuditEventDto;
import com.gnm.audit.AuditDtos.AuditEventPageDto;
import com.gnm.auth.Permissions;
import io.quarkus.hibernate.orm.panache.PanacheQuery;
import io.quarkus.panache.common.Page;
import io.quarkus.panache.common.Sort;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DefaultValue;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Admin-only read API for immutable {@link AuditEvent} security logs. */
@Path("/api/audit")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed(Permissions.ROLE_ADMIN)
public class AuditResource {

    @GET
    public AuditEventPageDto listAuditEvents(
            @QueryParam("page") @DefaultValue("0") int page,
            @QueryParam("size") @DefaultValue("50") int size,
            @QueryParam("action") String action,
            @QueryParam("actor") String actor,
            @QueryParam("outcome") String outcome) {
        int safePage = Math.max(0, page);
        int safeSize = Math.clamp(size, 1, 200);

        StringBuilder where = new StringBuilder("1 = 1");
        Map<String, Object> params = new HashMap<>();
        if (action != null && !action.isBlank()) {
            where.append(" and action = :action");
            params.put("action", action.trim());
        }
        if (actor != null && !actor.isBlank()) {
            where.append(" and actor = :actor");
            params.put("actor", actor.trim());
        }
        if (outcome != null && !outcome.isBlank()) {
            where.append(" and outcome = :outcome");
            params.put("outcome", outcome.trim());
        }

        PanacheQuery<AuditEvent> query =
                AuditEvent.find(where.toString(), Sort.by("at").descending(), params);
        long total = query.count();
        List<AuditEventDto> items =
                query.page(Page.of(safePage, safeSize)).list().stream()
                        .map(AuditEventDto::fromEntity)
                        .toList();
        return new AuditEventPageDto(items, safePage, safeSize, total);
    }
}
