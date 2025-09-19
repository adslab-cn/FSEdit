package mytest.pun31;

import it.unisa.dia.gas.jpbc.Element;
import org.bouncycastle.crypto.CipherParameters;

import java.io.Serializable;
import java.util.BitSet;
import java.util.List;


public class Pun31PunctureKey implements CipherParameters, Serializable {
    private transient Element K0;
    byte[] K0Byte;
    private transient Element K1;
    byte[] K1Byte;
    private transient List<Element> Kn2;
    byte[][] Kn2Byte;
    private transient BitSet T;

    public Element getK0() {
        return K0;
    }

    public Element getK1() {
        return K1;
    }

    public List<Element> getKn2() {
        return Kn2;
    }

    public BitSet getT() {
        return T;
    }

    public void setT(BitSet t) {
        T = t;
    }

    public Pun31PunctureKey(Element K0, Element K1, List<Element> Kn2, BitSet T) {
        this.K0 = K0;
        this.K0Byte = this.K0.toBytes();
        this.K1 = K1;
        this.K1Byte = this.K1.toBytes();
        this.Kn2 = Kn2;
        this.Kn2Byte = new byte[this.Kn2.size()][];
        for (int i = 0; i < this.Kn2.size(); i++) {
            this.Kn2Byte[i] = this.Kn2.get(i).toBytes();
        }
        this.T = T;
    }
    public void setK0(Element K0) {
        this.K0 = K0;
        this.K0Byte = this.K0.toBytes();
    }

    public void setK1(Element K1) {
        this.K1 = K1;
        this.K1Byte = this.K1.toBytes();
    }

    public void setKn2(List<Element> Kn2) {
        this.Kn2 = Kn2;
        this.Kn2Byte = new byte[this.Kn2.size()][];
        for (int i = 0; i < this.Kn2.size(); i++) {
            if(this.Kn2.get(i)!=null)   {
                this.Kn2Byte[i] = this.Kn2.get(i).toBytes();
            }
        }
    }

    public Integer getBytesLen() {
        Integer len = 0;
        len += this.K0.toBytes().length;
        len += this.K1.toBytes().length;
        for (int i = 0; i < this.Kn2.size(); i++) {
            if (this.Kn2.get(i) != null) {
                len += this.Kn2.get(i).toBytes().length;
            }
        }
//        len += this.T.length();
        return len;
    }
}
