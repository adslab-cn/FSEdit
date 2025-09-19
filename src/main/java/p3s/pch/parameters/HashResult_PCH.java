package p3s.pch.parameters;

import p3s.pch.abe.Parameters.CipherText_FAME;
import p3s.pch.chet.parameters.HashResult_CHET;

import java.io.Serializable;

public class HashResult_PCH implements Serializable {
    HashResult_CHET hashResult_chet ;
    CipherText_FAME cipherText_fame ;

    public HashResult_CHET getHashResult_chet() {
        return hashResult_chet;
    }

    public CipherText_FAME getCipherText_fame() {
        return cipherText_fame;
    }

    public HashResult_PCH(HashResult_CHET hashResult_chet, CipherText_FAME cipherText_fame) {
        this.hashResult_chet = hashResult_chet;
        this.cipherText_fame = cipherText_fame;
    }
}
