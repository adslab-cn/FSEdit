package p3s.pch.parameters;

public class KeyPair_PCH  {
    private PublicKey_PCH pk_PCH;
    private SecretKey_PCH sk_PCH;


    public KeyPair_PCH(PublicKey_PCH pk_PCH, SecretKey_PCH sk_PCH) {
        this.pk_PCH =pk_PCH;
        this.sk_PCH =sk_PCH ;
    }

    public PublicKey_PCH getPk_PCH() {
        return pk_PCH;
    }

    public SecretKey_PCH getSk_PCH() {
        return sk_PCH;
    }
}
