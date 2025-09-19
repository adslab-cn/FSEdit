package p3s.sps;

import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;

public class SecretKey_SPS implements Serializable {
    transient Element[] u;
    byte[][] uByte;
    transient Element v;
    byte[] vByte;
    public SecretKey_SPS(Element[] u, Element v){
        this.u  =u;
        this.uByte = new byte[this.u.length][];
        for(int i=0;i<this.u.length;i++){
            this.uByte[i] = this.u[i].toBytes();
        }
        this.v =v;
        this.vByte = this.v.toBytes();
    }

    public Element[] getU() {
        return u;
    }

    public Element getV() {
        return v;
    }
}
