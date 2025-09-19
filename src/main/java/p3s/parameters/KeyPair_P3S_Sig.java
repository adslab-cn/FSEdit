package p3s.parameters;

public class KeyPair_P3S_Sig {
    PublicKey_P3S_Sig pk_p3S_sig;
    SecretKey_P3S_Sig sk_p3s_sig;

    public PublicKey_P3S_Sig getPk_p3S_sig() {
        return pk_p3S_sig;
    }

    public SecretKey_P3S_Sig getSk_p3s_sig() {
        return sk_p3s_sig;
    }

    public KeyPair_P3S_Sig(PublicKey_P3S_Sig pk_p3S_sig, SecretKey_P3S_Sig sk_p3s_sig) {
        this.pk_p3S_sig = pk_p3S_sig;
        this.sk_p3s_sig = sk_p3s_sig;
    }
}
