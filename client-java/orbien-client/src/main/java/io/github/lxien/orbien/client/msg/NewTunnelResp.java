package io.github.lxien.orbien.client.msg;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;

@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public class NewTunnelResp {
    public String tunnelName = "";
    public String remoteAddr = "";
    public String error = "";
    @JsonInclude(JsonInclude.Include.NON_EMPTY)
    public String requestId = "";
}
