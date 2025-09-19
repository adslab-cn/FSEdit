package p3s.parameters;

import it.unisa.dia.gas.jpbc.Element;
import p3s.CSEnc.SecretKey_CS;
import p3s.sps.SecretKey_SPS;

import java.io.Serializable;

public class SecretKey_P3S_Sig implements Serializable {
    transient Element x1;
    byte[] x1Byte;
    SecretKey_SPS secretKey_SPS_;
    SecretKey_CS secretKey_cs ;

    public Element getX1() {
        return x1;
    }

    public SecretKey_SPS getSecretKey_SPS_() {
        return secretKey_SPS_;
    }

    public SecretKey_CS getSecretKey_cs() {
        return secretKey_cs;
    }

    public SecretKey_P3S_Sig(Element x1, SecretKey_SPS secretKey_SPS_, SecretKey_CS secretKey_cs) {
        this.x1 = x1;
        this.x1Byte = this.x1.toBytes();
        this.secretKey_SPS_ = secretKey_SPS_;
        this.secretKey_cs = secretKey_cs;
    }
}
