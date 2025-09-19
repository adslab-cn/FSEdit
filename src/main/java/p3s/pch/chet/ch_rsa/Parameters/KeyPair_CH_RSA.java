package p3s.pch.chet.ch_rsa.Parameters;

public class KeyPair_CH_RSA {
    private PublicKey_CH_RSA pk_ch_rsa ;
    private SecretKey_CH_RSA sk_ch_rsa ;

    public PublicKey_CH_RSA getPk_ch_rsa() {
        return pk_ch_rsa;
    }

    public SecretKey_CH_RSA getSk_ch_rsa() {
        return sk_ch_rsa;
    }

    public KeyPair_CH_RSA(PublicKey_CH_RSA pk_ch_rsa, SecretKey_CH_RSA sk_ch_rsa) {
        this.pk_ch_rsa = pk_ch_rsa;
        this.sk_ch_rsa = sk_ch_rsa;
    }
}
