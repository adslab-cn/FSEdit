package p3s.sps;

import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;

public class SPSSignature implements Serializable {
    transient Element g_r;
    byte[] g_rByte;
    transient Element h_s;
    byte[] h_sByte;
    transient Element[] h_t;
    byte[][] h_tByte;
    transient Element[] msg;//used for p3s nizk

    public SPSSignature(Element g_r, Element h_s, Element[] h_t){
        this.g_r =g_r;
        this.g_rByte = this.g_r.toBytes();
        this.h_s = h_s;
        this.h_sByte = this.h_s.toBytes();
        this.h_t = h_t;
        this.h_tByte = new byte[this.h_t.length][];
        for(int i=0;i<this.h_t.length;i++){
            this.h_tByte[i] = this.h_t[i].toBytes();
        }
    }

    public Element[] getMsg() {
        return msg;
    }

    public void setMsg(Element[] msg) {
        this.msg = msg;
    }

    public Element getG_r() {
        return g_r;
    }

    public Element getH_s() {
        return h_s;
    }

    public Element[] getH_t() {
        return h_t;
    }
}
