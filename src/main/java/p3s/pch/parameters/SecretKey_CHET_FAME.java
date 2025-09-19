package p3s.pch.parameters;

import p3s.pch.abe.Parameters.SecretKey_FAME;
import p3s.pch.chet.parameters.SecretKey_CHET;

import java.io.Serializable;

public class SecretKey_CHET_FAME implements Serializable {
    SecretKey_CHET sk_CHET ;
    SecretKey_FAME sk_S_FAME ;

    public SecretKey_CHET_FAME(SecretKey_CHET sk_CHET, SecretKey_FAME sk_S_FAME) {
        this.sk_CHET = sk_CHET;
        this.sk_S_FAME = sk_S_FAME;
    }

    public SecretKey_CHET getSk_CHET() {
        return sk_CHET;
    }

    public SecretKey_FAME getSk_S_FAME() {
        return sk_S_FAME;
    }
}
