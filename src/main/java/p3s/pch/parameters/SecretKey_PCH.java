package p3s.pch.parameters;


import p3s.pch.abe.Parameters.MasterSecretKey_FAME;
import p3s.pch.chet.parameters.SecretKey_CHET;

import java.io.Serializable;

public class SecretKey_PCH implements Serializable {
    MasterSecretKey_FAME msk_FAME ;
    SecretKey_CHET sk_CHET ;

    public SecretKey_PCH(MasterSecretKey_FAME msk_FAME, SecretKey_CHET sk_CHET) {
        this.msk_FAME = msk_FAME;
        this.sk_CHET = sk_CHET;
    }

    public MasterSecretKey_FAME getMsk_FAME() {
        return msk_FAME;
    }

    public SecretKey_CHET getSk_CHET() {
        return sk_CHET;
    }
}
