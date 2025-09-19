package iuss.vrs;

import it.unisa.dia.gas.jpbc.Element;
import org.bouncycastle.crypto.CipherParameters;

import java.io.Serializable;


public class NIZKProof  implements Serializable {
    private transient Element R;
    byte[] RByte;
    private transient Element S;
    byte[] SByte;
    private transient Element c;
    byte[] cByte;
    private transient Element gamma;
    byte[] gammaByte;

    public Element getR() {
        return R;
    }

    public void setR(Element r) {
        R = r;
    }

    public Element getS() {
        return S;
    }

    public void setS(Element s) {
        S = s;
    }

    public Element getC() {
        return c;
    }

    public void setC(Element c) {
        this.c = c;
    }

    public Element getGamma() {
        return gamma;
    }

    public void setGamma(Element gamma) {
        this.gamma = gamma;
    }

    public NIZKProof(Element R, Element S, Element c, Element gamma){
        this.R = R;
        this.RByte = this.R.toBytes();
        this.S = S;
        this.SByte = this.S.toBytes();
        if(c!=null){
            this.c = c;
            this.cByte = this.c.toBytes();
        }
        if(gamma!=null){
            this.gamma = gamma;
            this.gammaByte = this.gamma.toBytes();
        }
    }
    public void seC(Element c){
        this.c = c;
        this.cByte = this.c.toBytes();
    }
}
