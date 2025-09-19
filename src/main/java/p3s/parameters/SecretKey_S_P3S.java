package p3s.parameters;

import p3s.pch.parameters.SecretKey_CHET_FAME;
import p3s.sps.SPSSignature;

import java.io.Serializable;

public class SecretKey_S_P3S implements Serializable {
    SPSSignature sigma_sks ;
    SecretKey_CHET_FAME sk_Sp;

    public SPSSignature getSigma_sks() {
        return sigma_sks;
    }

    public SecretKey_CHET_FAME getSk_Sp() {
        return sk_Sp;
    }

    public SecretKey_S_P3S(SPSSignature sigma_sks, SecretKey_CHET_FAME sk_Sp) {
        this.sigma_sks = sigma_sks;
        this.sk_Sp = sk_Sp;
    }
}
