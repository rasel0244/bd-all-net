import com.bdallnet.vpn.net.Duplex;
import com.bdallnet.vpn.vpn.DnsForwarder;
import com.bdallnet.vpn.vpn.DnsOverHttps;
import java.io.*;
import java.lang.reflect.Field;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import kotlin.Unit;

/** Host-JVM regressions; no network or Android device access. */
public class DnsRecoveryHarness {
    static int pass, fail;
    static void check(String name, boolean value) {
        System.out.println((value ? "PASS " : "FAIL ") + name);
        if (value) pass++; else fail++;
    }
    static Object field(Object o, String name) throws Exception {
        Field f = o.getClass().getDeclaredField(name); f.setAccessible(true); return f.get(o);
    }
    @SuppressWarnings("unchecked")
    static Map<String, Long> failures(DnsForwarder f) throws Exception {
        return (Map<String, Long>) field(f, "failedUntil");
    }
    static Duplex empty() {
        return new Duplex(new ByteArrayInputStream(new byte[0]), new ByteArrayOutputStream(), () -> Unit.INSTANCE);
    }
    static byte[] response(byte[] q, int rcode) {
        byte[] r = Arrays.copyOf(q, q.length + (rcode == 0 ? 16 : 0));
        r[2] = (byte)0x81; r[3] = (byte)(0x80 | rcode); r[6] = 0; r[7] = (byte)(rcode == 0 ? 1 : 0);
        if (rcode == 0) System.arraycopy(new byte[]{(byte)0xc0,12,0,1,0,1,0,0,0,1,0,4,9,8,7,6},0,r,q.length,16);
        return r;
    }
    static Duplex stalled() {
        AtomicBoolean closed = new AtomicBoolean();
        InputStream in = new InputStream() {
            public int read() throws IOException {
                synchronized (closed) {
                    while (!closed.get()) try { closed.wait(); }
                    catch (InterruptedException e) { Thread.currentThread().interrupt(); return -1; }
                }
                return -1;
            }
        };
        return new Duplex(in, new ByteArrayOutputStream(), () -> {
            synchronized (closed) { closed.set(true); closed.notifyAll(); } return Unit.INSTANCE;
        });
    }
    public static void main(String[] args) throws Exception {
        List<DnsOverHttps.Endpoint> endpoints = DnsOverHttps.INSTANCE.getENDPOINTS();
        AtomicInteger doh = new AtomicInteger();
        List<String> logs = Collections.synchronizedList(new ArrayList<>());
        DnsForwarder cooled = new DnsForwarder((host, port, budget) -> port == 53 ? stalled() : empty(),
            s -> { logs.add(s); return Unit.INSTANCE; }, 1500L, null, endpoints,
            (d,e,q,b) -> { doh.incrementAndGet(); return response(q,0); });
        for (DnsOverHttps.Endpoint e : endpoints) failures(cooled).put(e.getKey(),System.currentTimeMillis()+30000);
        DnsForwarder.ProbeResult recovered = cooled.probe("1.1.1.1","example.com",1500L);
        check("cooled DoH retains budget after stalled TCP", recovered.getOk() && doh.get()>0);
        cooled.close();

        DnsForwarder rejected = new DnsForwarder((h,p,b) -> empty(), s -> Unit.INSTANCE,
            1500L,null,endpoints,(d,e,q,b) -> response(q,2));
        check("SERVFAIL probe is offline", !rejected.probe("1.1.1.1","example.com",1500L).getOk());
        check("final DoH SERVFAIL is not marked working", (Long)field(rejected,"dohPreferredUntil")==0L);
        check("final DoH SERVFAIL enters cooldown", failures(rejected).containsKey(endpoints.get(endpoints.size()-1).getKey()));
        rejected.close();

        // Two simultaneous queries share a TCP stream. Cancelling one must
        // remove only its pending ID, not close the other query's connection.
        PipedOutputStream remote = new PipedOutputStream();
        PipedInputStream input = new PipedInputStream(remote,65536);
        BlockingQueue<byte[]> frames = new LinkedBlockingQueue<>();
        AtomicBoolean streamClosed = new AtomicBoolean();
        OutputStream output = new ByteArrayOutputStream() {
            public synchronized void write(byte[] b,int off,int len) { frames.add(Arrays.copyOfRange(b,off+2,off+len)); }
        };
        Duplex shared = new Duplex(input,output,() -> {
            streamClosed.set(true); try { remote.close(); } catch(IOException ignored) {} return Unit.INSTANCE;
        });
        List<String> cancelLogs = Collections.synchronizedList(new ArrayList<>());
        DnsForwarder cancel = new DnsForwarder((h,p,b) -> shared,
            s -> { cancelLogs.add(s); return Unit.INSTANCE; },6000L,null,Collections.emptyList(),(d,e,q,b) -> response(q,0));
        AtomicBoolean interruptRestored = new AtomicBoolean();
        Thread first = new Thread(() -> {
            cancel.probe("1.1.1.1","first.example",6000L);
            interruptRestored.set(Thread.currentThread().isInterrupted());
        });
        AtomicBoolean secondOk = new AtomicBoolean();
        Thread second = new Thread(() -> secondOk.set(cancel.probe("1.1.1.1","second.example",6000L).getOk()));
        first.start(); byte[] q1 = frames.poll(2,TimeUnit.SECONDS);
        second.start(); byte[] q2 = frames.poll(2,TimeUnit.SECONDS);
        check("both requests reached shared stream",q1!=null && q2!=null);
        first.interrupt(); first.join(1500L);
        check("cancelled lookup exits with interrupt restored",!first.isAlive() && interruptRestored.get());
        check("cancellation does not close shared stream",!streamClosed.get());
        if (!streamClosed.get() && q2!=null) {
            byte[] r=response(q2,0); remote.write(r.length>>8); remote.write(r.length); remote.write(r); remote.flush();
        }
        second.join(2000L);
        check("unrelated lookup still succeeds",secondOk.get());
        check("cancellation is not logged as resolver failure",cancelLogs.stream().noneMatch(s -> s.contains("InterruptedException")));
        cancel.close(); first.join(1000L); second.join(1000L);
        System.out.println("RESULT "+pass+" passed / "+fail+" failed");
        if(fail>0) System.exit(1);
    }
}
