import java.security.Signature;
import javax.crypto.Cipher;
class Approved {
    void configure() throws Exception {
        Signature.getInstance("ML-DSA-65");
        Cipher.getInstance("AES/GCM/NoPadding");
    }
}
