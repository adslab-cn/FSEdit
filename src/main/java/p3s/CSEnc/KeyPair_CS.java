package p3s.CSEnc;

public class KeyPair_CS {
    PublicKey_CS publicKeyCS;
    SecretKey_CS secretKeyCS;
    public KeyPair_CS(PublicKey_CS publicKeyCS, SecretKey_CS secretKeyCS){
        this.publicKeyCS = publicKeyCS;
        this.secretKeyCS = secretKeyCS;
    }

    public PublicKey_CS getCsPublicKey() {
        return publicKeyCS;
    }

    public SecretKey_CS getCsSecretKey() {
        return secretKeyCS;
    }
}
