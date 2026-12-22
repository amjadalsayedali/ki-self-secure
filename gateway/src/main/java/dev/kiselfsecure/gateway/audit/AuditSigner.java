package dev.kiselfsecure.gateway.audit;

import dev.kiselfsecure.gateway.support.Canonical;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Ed25519 key for signed checkpoints and signed exports (ADR-009).
 *
 * <p>The private key is a PKCS#8 PEM file ({@code openssl genpkey -algorithm ed25519}), the public key
 * the matching SubjectPublicKeyInfo PEM ({@code openssl pkey -pubout}). Both are mounted read-only and
 * never stored in the database, so whoever can write the database cannot forge a signature.
 * At start the signer signs and verifies a probe, so a public key that does not belong to the private
 * key stops the gateway instead of producing signatures nobody can check.
 */
@Component
public class AuditSigner {

    /** DER prefix of an Ed25519 SubjectPublicKeyInfo; the raw 32-byte key follows (RFC 8410). */
    private static final byte[] SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");

    private final PrivateKey privateKey;
    private final PublicKey publicKey;
    private final Map<String, PublicKey> trusted;

    @Autowired
    public AuditSigner(@Value("${kss.audit.signing.private-key-file:}") String privateKeyFile,
                       @Value("${kss.audit.signing.public-key-file:}") String publicKeyFile,
                       @Value("${kss.audit.signing.trusted-public-key-files:}") List<String> trustedFiles,
                       @Value("${kss.audit.signing.required:false}") boolean required) {
        this(load(privateKeyFile, publicKeyFile), trustedFiles.stream()
                .filter(s -> !s.isBlank()).map(s -> readPublicKey(Path.of(s.strip()))).toList(), required);
    }

    AuditSigner(Optional<KeyPairFiles> pair, List<PublicKey> extraTrusted, boolean required) {
        if (pair.isEmpty() && required) {
            throw new IllegalStateException("kss.audit.signing.required is true, but no signing key is configured "
                    + "(kss.audit.signing.private-key-file and public-key-file, ADR-009)");
        }
        this.privateKey = pair.map(KeyPairFiles::privateKey).orElse(null);
        this.publicKey = pair.map(KeyPairFiles::publicKey).orElse(null);
        if (privateKey != null) {
            byte[] probe = "kss-audit-key-probe".getBytes(StandardCharsets.US_ASCII);
            if (!verify(publicKey, probe, sign(probe))) {
                throw new IllegalStateException("audit signing: the public key does not belong to the private key");
            }
        }
        Map<String, PublicKey> keys = new LinkedHashMap<>();
        if (publicKey != null) {
            keys.put(keyId(publicKey), publicKey);
        }
        extraTrusted.forEach(k -> keys.put(keyId(k), k));
        this.trusted = Map.copyOf(keys);
    }

    /** No key: checkpoints and signed exports are off. */
    public static AuditSigner disabled() {
        return new AuditSigner(Optional.empty(), List.of(), false);
    }

    public static AuditSigner of(PrivateKey privateKey, PublicKey publicKey) {
        return new AuditSigner(Optional.of(new KeyPairFiles(privateKey, publicKey)), List.of(), true);
    }

    public record KeyPairFiles(PrivateKey privateKey, PublicKey publicKey) {}

    public boolean enabled() {
        return privateKey != null;
    }

    public String keyId() {
        return publicKey == null ? null : keyId(publicKey);
    }

    public PublicKey publicKey() {
        return publicKey;
    }

    /** Keys a signature may come from: the own key plus older keys after a rotation. */
    public Map<String, PublicKey> trustedKeys() {
        return trusted;
    }

    public byte[] sign(byte[] message) {
        if (privateKey == null) {
            throw new IllegalStateException("audit signing is not configured");
        }
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(privateKey);
            s.update(message);
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Ed25519 signing failed", e);
        }
    }

    public static boolean verify(PublicKey key, byte[] message, byte[] signature) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(key);
            s.update(message);
            return s.verify(signature);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    /** The 32 raw key bytes, as RFC 8032 and most tools show them. */
    public static byte[] rawPublicKey(PublicKey key) {
        byte[] der = key.getEncoded();
        if (der.length != SPKI_PREFIX.length + 32 || !Arrays.equals(der, 0, SPKI_PREFIX.length, SPKI_PREFIX, 0, SPKI_PREFIX.length)) {
            throw new IllegalArgumentException("not an Ed25519 public key");
        }
        return Arrays.copyOfRange(der, SPKI_PREFIX.length, der.length);
    }

    /**
     * {@code ed25519:} plus the full SHA-256 (64 hex digits) over the raw public key. It is the trust
     * anchor for external checks, so it is not shortened (review of PR 21, W1).
     */
    public static String keyId(PublicKey key) {
        return "ed25519:" + HexFormat.of().formatHex(Canonical.sha256(rawPublicKey(key)));
    }

    public static String publicKeyPem(PublicKey key) {
        return "-----BEGIN PUBLIC KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(key.getEncoded()) + "\n-----END PUBLIC KEY-----\n";
    }

    private static Optional<KeyPairFiles> load(String privateKeyFile, String publicKeyFile) {
        boolean hasPrivate = privateKeyFile != null && !privateKeyFile.isBlank();
        boolean hasPublic = publicKeyFile != null && !publicKeyFile.isBlank();
        if (!hasPrivate && !hasPublic) {
            return Optional.empty();
        }
        if (hasPrivate != hasPublic) {
            throw new IllegalStateException("audit signing needs both kss.audit.signing.private-key-file and public-key-file");
        }
        return Optional.of(new KeyPairFiles(readPrivateKey(Path.of(privateKeyFile)), readPublicKey(Path.of(publicKeyFile))));
    }

    static PrivateKey readPrivateKey(Path file) {
        try {
            return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(pem(file, "PRIVATE KEY")));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("audit signing: " + file + " is not an Ed25519 private key (PKCS#8 PEM)", e);
        }
    }

    public static PublicKey readPublicKey(Path file) {
        try {
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(pem(file, "PUBLIC KEY")));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("audit signing: " + file + " is not an Ed25519 public key (PEM)", e);
        }
    }

    private static byte[] pem(Path file, String label) {
        String text;
        try {
            text = Files.readString(file, StandardCharsets.US_ASCII);
        } catch (IOException e) {
            throw new IllegalStateException("audit signing: cannot read " + file, e);
        }
        String begin = "-----BEGIN " + label + "-----";
        String end = "-----END " + label + "-----";
        int b = text.indexOf(begin);
        int e = text.indexOf(end);
        if (b < 0 || e < b) {
            throw new IllegalStateException("audit signing: " + file + " has no " + begin + " block");
        }
        return Base64.getMimeDecoder().decode(text.substring(b + begin.length(), e));
    }
}
