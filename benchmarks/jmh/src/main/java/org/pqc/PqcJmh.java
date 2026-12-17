package org.pqc;

import java.security.*;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import javax.crypto.KEM;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.openjdk.jmh.annotations.*;

@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 5)
@Measurement(iterations = 10)
@Fork(3)
public class PqcJmh {
    @Param({"JDK", "BC"})
    public String implementation;
    private KeyPairGenerator kemKpg, sigKpg;
    private KEM.Encapsulator enc;
    private KEM.Decapsulator dec;
    private byte[] ciphertext, signature, message;
    private KeyPair signingKeys;
    private String signingProvider;

    @Setup(Level.Trial)
    public void setup() throws GeneralSecurityException {
        Security.addProvider(new BouncyCastleProvider());
        String kemProvider = implementation.equals("BC") ? "BC" : "SunJCE";
        signingProvider = implementation.equals("BC") ? "BC" : "SUN";
        kemKpg = KeyPairGenerator.getInstance("ML-KEM-768", kemProvider);
        sigKpg = KeyPairGenerator.getInstance("ML-DSA-65", signingProvider);
        KeyPair kemKeys = kemKpg.generateKeyPair();
        signingKeys = sigKpg.generateKeyPair();
        KEM kem = KEM.getInstance("ML-KEM", kemProvider);
        enc = kem.newEncapsulator(kemKeys.getPublic());
        dec = kem.newDecapsulator(kemKeys.getPrivate());
        KEM.Encapsulated sample = enc.encapsulate();
        ciphertext = sample.encapsulation();
        if (!Arrays.equals(sample.key().getEncoded(), dec.decapsulate(ciphertext).getEncoded()))
            throw new IllegalStateException("KEM round trip failed");
        message = new byte[1024];
        new SecureRandom().nextBytes(message);
        signature = sign();
        if (!verify()) throw new IllegalStateException("Signature verification failed");
    }

    @Benchmark public KeyPair kemKeygen() { return kemKpg.generateKeyPair(); }
    @Benchmark public KeyPair signatureKeygen() { return sigKpg.generateKeyPair(); }
    @Benchmark public KEM.Encapsulated encapsulate() { return enc.encapsulate(); }
    @Benchmark public Object decapsulate() throws GeneralSecurityException { return dec.decapsulate(ciphertext); }
    // These two operations deliberately include Signature instance construction and initialization.
    @Benchmark public byte[] sign() throws GeneralSecurityException {
        Signature s = Signature.getInstance("ML-DSA-65", signingProvider);
        s.initSign(signingKeys.getPrivate());
        s.update(message);
        return s.sign();
    }
    @Benchmark public boolean verify() throws GeneralSecurityException {
        Signature s = Signature.getInstance("ML-DSA-65", signingProvider);
        s.initVerify(signingKeys.getPublic());
        s.update(message);
        return s.verify(signature);
    }
}
