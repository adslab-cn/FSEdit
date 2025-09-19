package p3s.CSEnc;

import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;

public class PublicKey_CS implements Serializable {
    transient Element g1;
    transient Element g2;
    transient Element c;
    transient Element d;
    transient Element h;
    byte[] g1Byte ;
    byte[] g2Byte ;
    byte[] cByte ;
    byte[] dByte ;
    byte[] hByte ;
    public PublicKey_CS(Element g1, Element g2, Element c, Element d, Element h) {
        this.g1 = g1;
        this.g2 = g2;
        this.c = c;
        this.d = d;
        this.h = h;
        g1Byte=this.g1.toBytes();
        g2Byte=this.g2.toBytes();
        cByte=this.c.toBytes();
        dByte=this.d.toBytes();
        hByte=this.h.toBytes();
    }

    public Element getG1() {
        return g1;
    }

    public Element getG2() {
        return g2;
    }

    public Element getC() {
        return c;
    }

    public Element getD() {
        return d;
    }

    public Element getH() {
        return h;
    }
}
