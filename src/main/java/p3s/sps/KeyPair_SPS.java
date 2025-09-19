package p3s.sps;

public class KeyPair_SPS {
    PublicKey_SPS pk_sign;
    SecretKey_SPS sk_sign;

    public PublicKey_SPS getPk_sign() {
        return pk_sign;
    }

    public SecretKey_SPS getSk_sign() {
        return sk_sign;
    }

    public KeyPair_SPS(PublicKey_SPS pk_sign, SecretKey_SPS sk_sign) {
        this.pk_sign = pk_sign;
        this.sk_sign = sk_sign;
    }
}
