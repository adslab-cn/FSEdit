package p3s.pch.chet.parameters;

public class KeyPair_CHET  {
    private PublicKey_CHET pk_chet;
    private SecretKey_CHET sk_chet;

    public KeyPair_CHET(PublicKey_CHET pk_chet,SecretKey_CHET sk_chet) {
        this.pk_chet =pk_chet;
        this.sk_chet =sk_chet ;
    }

    public PublicKey_CHET getPk_chet() {
        return pk_chet;
    }

    public SecretKey_CHET getSk_chet() {
        return sk_chet;
    }
}
