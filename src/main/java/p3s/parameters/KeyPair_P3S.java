package p3s.parameters;

public class KeyPair_P3S {
    PublicKey_P3S pk_p3s;
    SecretKey_P3S sk_p3s;

    public PublicKey_P3S getPk_p3s() {
        return pk_p3s;
    }

    public SecretKey_P3S getSk_p3s() {
        return sk_p3s;
    }

    public KeyPair_P3S(PublicKey_P3S pk_p3s, SecretKey_P3S sk_p3s) {
        this.pk_p3s = pk_p3s;
        this.sk_p3s = sk_p3s;
    }
}
