package p3s.CSEnc;

import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;

public class CipherText_CS implements Serializable {
    transient Element u1;
    byte[] u1Byte;
    transient Element u2;
    byte[] u2Byte;
    transient Element e;
    byte[] eByte;
    transient Element v;
    byte[] vByte;
    transient Element r;//used for p3s nizk
    transient Element a;//used for p3s nizk

    public CipherText_CS(Element u1, Element u2, Element e, Element v){
        this.u1 = u1;
        this.u1Byte = this.u1.toBytes();
        this.u2 = u2;
        this.u2Byte = this.u2.toBytes();
        this.e = e;
        this.eByte = this.e.toBytes();
        this.v =v;
        this.vByte = this.v.toBytes();
    }

    public Element getR() {
        return r;
    }

    public void setR(Element r) {
        this.r = r;
    }

    public Element getU1() {
        return u1;
    }

    public Element getU2() {
        return u2;
    }

    public Element getE() {
        return e;
    }

    public Element getV() {
        return v;
    }

    public Element getA() {
        return a;
    }

    public void setA(Element a) {
        this.a = a;
    }
}
