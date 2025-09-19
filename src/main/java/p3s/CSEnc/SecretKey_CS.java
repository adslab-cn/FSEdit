package p3s.CSEnc;

import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;

public class SecretKey_CS implements Serializable {
    transient Element x1;
    byte[] x1Byte;
    transient Element x2;
    byte[] x2Byte;
    transient Element y1;
    byte[] y1Byte;
    transient Element y2;
    byte[] y2Byte;
    transient Element z;
    byte[] zByte;

    public SecretKey_CS(Element x1, Element x2, Element y1, Element y2, Element z) {
        this.x1 = x1;
        this.x1Byte = this.x1.toBytes();
        this.x2 = x2;
        this.x2Byte = this.x2.toBytes();
        this.y1 = y1;
        this.y1Byte = this.y1.toBytes();
        this.y2 = y2;
        this.y2Byte = this.y2.toBytes();
        this.z = z;
        this.zByte = this.z.toBytes();
    }

    public Element getX1() {
        return x1;
    }

    public Element getX2() {
        return x2;
    }

    public Element getY1() {
        return y1;
    }

    public Element getY2() {
        return y2;
    }

    public Element getZ() {
        return z;
    }
}
