package io.github.lxien.orbien.client.msg;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.lxien.orbien.client.netty.MsgFrameDecoder;
import io.github.lxien.orbien.client.netty.MsgFrameEncoder;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.*;

@RunWith(Parameterized.class)
public class ControlFramesTest {
    @Parameterized.Parameters(name = "{index}: {0}")
    public static List<Object[]> cases() throws Exception {
        Path path = Path.of("../../tests/protocol/control-frames.json");
        JsonNode cases = MsgCodec.mapper().readTree(Files.readAllBytes(path));
        assertTrue(cases.isArray() && !cases.isEmpty());
        List<Object[]> rows = new ArrayList<>();
        cases.forEach(c -> rows.add(new Object[]{c.get("message").asText(), c}));
        return rows;
    }

    private final String message;
    private final JsonNode fixture;

    public ControlFramesTest(String message, JsonNode fixture) {
        this.message = message;
        this.fixture = fixture;
    }

    @Test
    public void fragmentedFrameRoundTrip() throws Exception {
        String type = fixture.get("type").asText();
        assertEquals(1, type.length());
        byte tag = (byte) type.charAt(0);
        byte[] body = MsgCodec.mapper().writeValueAsBytes(fixture.get("body"));
        byte[] frame = ByteBuffer.allocate(5 + body.length).order(ByteOrder.LITTLE_ENDIAN)
                .put(tag).putInt(body.length).put(body).array();
        EmbeddedChannel channel = new EmbeddedChannel(new MsgFrameDecoder(), new MsgFrameEncoder());
        try {
            assertFalse(channel.writeInbound(Unpooled.wrappedBuffer(frame, 0, 4)));
            assertFalse(channel.writeInbound(Unpooled.wrappedBuffer(frame, 4, 1)));
            assertTrue(channel.writeInbound(Unpooled.wrappedBuffer(frame, 5, body.length)));
            WireMessage decoded = channel.readInbound();
            assertEquals(tag, decoded.type());
            assertEquals(message, decoded.body().getClass().getSimpleName());
            assertTrue(channel.writeOutbound(decoded));
            ByteBuf out = channel.readOutbound();
            try {
                assertEquals(tag, out.readByte());
                int length = out.readIntLE();
                assertEquals(length, out.readableBytes());
                byte[] bytes = new byte[length];
                out.readBytes(bytes);
                assertEquals(fixture.get("expected"), MsgCodec.mapper().readTree(bytes));
            } finally {
                out.release();
            }
        } finally {
            channel.finishAndReleaseAll();
        }
    }
}
