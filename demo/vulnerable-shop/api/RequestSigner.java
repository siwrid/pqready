// Signs outbound API calls (deliberately vulnerable demo code)
import java.security.*;
import javax.crypto.Cipher;

public class RequestSigner {
    public byte[] sign(PrivateKey key, byte[] body) throws Exception {
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(key);
        sig.update(body);
        return sig.sign();
    }

    public Cipher cacheCipher() throws Exception {
        return Cipher.getInstance("AES");
    }
}
