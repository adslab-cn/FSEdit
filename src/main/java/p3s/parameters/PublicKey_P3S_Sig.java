package p3s.parameters;

import it.unisa.dia.gas.jpbc.Element;
import p3s.CSEnc.PublicKey_CS;
import p3s.sps.PublicKey_SPS;

import java.io.Serializable;

public class PublicKey_P3S_Sig implements Serializable {
    transient Element y1 ;
    byte[] y1Byte ;
    PublicKey_SPS publicKey_SPS;
    PublicKey_CS publicKey_cs ;

    public Element getY1() {
        return y1;
    }

    public PublicKey_SPS getPublicKey_SPS() {
        return publicKey_SPS;
    }

    public PublicKey_CS getPublicKey_cs() {
        return publicKey_cs;
    }

    public PublicKey_P3S_Sig(Element y1, PublicKey_SPS publicKey_SPS_, PublicKey_CS publicKey_cs) {
        this.y1 = y1;
        this.y1Byte =this.y1.toBytes() ;
        this.publicKey_SPS = publicKey_SPS_;
        this.publicKey_cs = publicKey_cs;
    }
}
