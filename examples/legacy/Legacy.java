import java.security.Signature;
import javax.crypto.KeyAgreement;
class Legacy {
    void configure() throws Exception {
        Signature.getInstance("SHA256withRSA");
        KeyAgreement.getInstance("X25519");
    }
}
