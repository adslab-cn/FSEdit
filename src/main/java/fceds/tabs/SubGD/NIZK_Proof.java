package fceds.tabs.SubGD;


import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;

public class NIZK_Proof implements Serializable {
    transient Element[] c;

    transient Element[] d;

    transient Element theta;
    byte[] thetaByte;
    public NIZK_Proof( Element[] c, Element[] d, Element theta){
        this.c =c;
//        this.cByte = new byte[this.c.length][];
//        for(int i=0;i<this.c.length;i++){
//            this.cByte[i] = this.c[i].toBytes();
//        }
        this.d = d;
//        this.dByte = new byte[this.d.length][];
//        for(int i=0;i<this.d.length;i++){
//            this.dByte[i] = this.d[i].toBytes();
//        }
        this.theta = theta;
        this.thetaByte = this.theta.toBytes();
    }

    public Element[] getC() {
        return c;
    }

    public void setC(Element[] c) {
        this.c = c;
    }

    public Element[] getD() {
        return d;
    }

    public void setD(Element[] d) {
        this.d = d;
    }

    public Element getTheta() {
        return theta;
    }

    public void setTheta(Element theta) {
        this.theta = theta;
    }
}
