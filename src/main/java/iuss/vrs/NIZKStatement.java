package iuss.vrs;

import it.unisa.dia.gas.jpbc.Element;
import org.bouncycastle.crypto.CipherParameters;

import java.io.Serializable;

public class NIZKStatement  implements Serializable {
    private transient Element h;
    byte[] hByte;
    private transient Element z;
    byte[] zByte;
    private transient Element g;
    byte[] gByte;
    private transient Element y;
    byte[] yByte;

    public Element getH() {
        return h;
    }

    public void setH(Element h) {
        this.h = h;
    }

    public Element getZ() {
        return z;
    }

    public void setZ(Element z) {
        this.z = z;
    }

    public Element getG() {
        return g;
    }

    public void setG(Element g) {
        this.g = g;
    }

    public Element getY() {
        return y;
    }

    public void setY(Element y) {
        this.y = y;
    }

    public NIZKStatement(Element h, Element z, Element g, Element y){
        this.h = h;
        this.hByte = this.h.toBytes();
        this.z = z;
        this.zByte = this.z.toBytes();
        this.g = g;
        this.gByte = this.g.toBytes();
        this.y = y;
        this.yByte = this.y.toBytes();
    }
}
