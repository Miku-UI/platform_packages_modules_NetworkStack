/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package android.net.dhcp;

import static android.system.OsConstants.EAGAIN;
import static android.system.OsConstants.EBADF;
import static android.system.OsConstants.EINTR;
import static org.junit.Assert.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

import static org.mockito.Mockito.when;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.spy;

import android.content.Context;
import android.net.MacAddress;
import android.net.dhcp.DhcpClient;
import android.net.metrics.DhcpErrorEvent;
import android.net.metrics.IpConnectivityLog;
import android.os.Handler;
import android.os.HandlerThread;

import androidx.test.filters.SmallTest;
import androidx.test.runner.AndroidJUnit4;

import com.android.dx.mockito.inline.extended.ExtendedMockito;
import com.android.internal.util.StateMachine;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.mockito.MockitoSession;
import org.mockito.quality.Strictness;

import java.io.FileDescriptor;
import java.lang.reflect.Field;

import com.android.net.module.util.InterfaceParams;
import android.net.MacAddress;

@RunWith(AndroidJUnit4.class)
@SmallTest
public class DhcpPacketHandlerTest {

    @Mock private IpConnectivityLog mMetricsLog;
    @Mock private Context mContext;
    @Mock private StateMachine mController;
    private DhcpClient.Dependencies mDeps;

    private DhcpClient mDhcpClient;
    private DhcpClient.DhcpPacketHandler mPacketHandler;
    private HandlerThread mHandlerThread;

    @Before
    public void setUp() throws Exception {
        MockitoAnnotations.initMocks(this);

        mHandlerThread = new HandlerThread("DhcpPacketHandlerTest");
        mHandlerThread.start();
        Handler handler = new Handler(mHandlerThread.getLooper());

        when(mController.getHandler()).thenReturn(handler);

        mDeps = spy(new DhcpClient.Dependencies(
            mock(android.net.NetworkStackIpMemoryStore.class),
            mock(com.android.networkstack.metrics.IpProvisioningMetrics.class)
        ));
        doReturn("").when(mDeps).getCustomHostname(any());
        doReturn(false).when(mDeps).getSendHostnameOverlaySetting(any());

        InterfaceParams iface =
                new InterfaceParams("wlan0", 1, MacAddress.fromString("00:11:22:33:44:55"));

        mDhcpClient = DhcpClient.makeDhcpClient(mContext, mController, iface, mDeps);

        Field metricsLogField = DhcpClient.class.getDeclaredField("mMetricsLog");
        metricsLogField.setAccessible(true);
        metricsLogField.set(mDhcpClient, mMetricsLog);

        mPacketHandler = mDhcpClient.new DhcpPacketHandler(handler);
    }

    @After
    public void tearDown() {
        mHandlerThread.quitSafely();
    }

    @Test
    public void testReadPacket_Success() throws Exception {
        FileDescriptor fd = new FileDescriptor();
        byte[] buffer = new byte[1500];

        doReturn(100).when(mDeps).read(fd, buffer, 0, buffer.length);

        int result = mPacketHandler.readPacket(fd, buffer);
        assertEquals(100, result);
        verifyNoMoreInteractions(mMetricsLog);
    }

    @Test
    public void testReadPacket_Eagain() throws Exception {
        FileDescriptor fd = new FileDescriptor();
        byte[] buffer = new byte[1500];

        doReturn(-EAGAIN).when(mDeps).read(fd, buffer, 0, buffer.length);

        int result = mPacketHandler.readPacket(fd, buffer);
        assertEquals(-EAGAIN, result);
        verifyNoMoreInteractions(mMetricsLog);
    }

    @Test
    public void testReadPacket_Eintr() throws Exception {
        FileDescriptor fd = new FileDescriptor();
        byte[] buffer = new byte[1500];

        doReturn(-EINTR).when(mDeps).read(fd, buffer, 0, buffer.length);

        int result = mPacketHandler.readPacket(fd, buffer);
        assertEquals(-EINTR, result);
        verifyNoMoreInteractions(mMetricsLog);
    }

    @Test
    public void testReadPacket_OtherErrorLogsMetric() throws Exception {
        FileDescriptor fd = new FileDescriptor();
        byte[] buffer = new byte[1500];

        doReturn(-EBADF).when(mDeps).read(fd, buffer, 0, buffer.length);

        int result = mPacketHandler.readPacket(fd, buffer);
        assertEquals(-EBADF, result);

        ArgumentCaptor<DhcpErrorEvent> captor = ArgumentCaptor.forClass(DhcpErrorEvent.class);
        verify(mMetricsLog).log(eq("wlan0"), captor.capture());
        assertEquals(DhcpErrorEvent.RECEIVE_ERROR, captor.getValue().errorCode);
    }
}
