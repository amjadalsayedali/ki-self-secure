package dev.kiselfsecure.gateway.live;

import dev.kiselfsecure.gateway.audit.AuditLog;
import dev.kiselfsecure.gateway.pipeline.InspectionPipeline;
import dev.kiselfsecure.gateway.support.InvalidConfigException;
import dev.kiselfsecure.gateway.transport.AgentRegistry;
import dev.kiselfsecure.gateway.upstream.UpstreamRegistry;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.actuate.autoconfigure.web.server.ConditionalOnManagementPort;
import org.springframework.boot.actuate.autoconfigure.web.server.ManagementPortType;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * Registers the live view on the management port only, and only with {@code kss.live.enabled=true}.
 *
 * <p>Loaded through {@code ManagementContextConfiguration.imports}. Deliberately not annotated with
 * {@code @Configuration}: component scanning would otherwise also put it on the public MCP port.
 */
public class LiveViewConfiguration {

    @Bean
    @ConditionalOnProperty(name = "kss.live.enabled", havingValue = "true")
    @ConditionalOnManagementPort(ManagementPortType.DIFFERENT)
    ServletRegistrationBean<LiveServlet> liveView(JdbcClient jdbc, AuditLog audit, InspectionPipeline pipeline,
                                                  UpstreamRegistry upstreams, AgentRegistry agents,
                                                  @Value("${kss.live.allowed-hosts:}") List<String> extraHosts) {
        if (agents.ids().contains(SelfTest.AGENT)) {
            throw new InvalidConfigException("agents.yaml: the id '" + SelfTest.AGENT + "' is reserved for the self-test");
        }
        Set<String> hosts = new HashSet<>(Set.of("localhost", "127.0.0.1", "[::1]"));
        extraHosts.stream().map(LiveServlet::hostName).filter(h -> !h.isBlank()).forEach(hosts::add);
        var bean = new ServletRegistrationBean<>(
                new LiveServlet(new LiveFeed(jdbc, audit), new SelfTest(pipeline, audit, upstreams), hosts), "/live/*");
        bean.setName("liveView");
        return bean;
    }
}
