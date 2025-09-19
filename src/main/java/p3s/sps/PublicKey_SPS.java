package p3s.sps;

import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;

public class PublicKey_SPS implements Serializable {
    transient Element[] g_u;
    byte[][] guByte ;
    transient Element g_v;
    byte[] gvByte ;

    public PublicKey_SPS(Element[] g_u, Element g_v) {
        this.g_u = g_u;
        this.guByte = new byte[g_u.length][];
        for(int i=0;i<this.g_u.length;i++){
            this.guByte[i] = this.g_u[i].toBytes();
        }
        this.g_v = g_v;
        gvByte = this.g_v.toBytes() ;
    }

    public Element[] getG_u() {
        return g_u;
    }

    public Element getG_v() {
        return g_v;
    }

    public int getLen(){
        int len = gvByte.length;
        for (int i=0;i<guByte.length;i++){
            len+=guByte[i].length;
        }
        return len;
    }
}
