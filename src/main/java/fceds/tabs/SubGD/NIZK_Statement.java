package fceds.tabs.SubGD;

import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;

public class NIZK_Statement implements Serializable {
    transient Element[] a;
    transient Element[] b;
    transient Element[] x;
    transient Element[] y;
    transient Element[] s;
    transient Element[] r;
    transient Element gamma;
    transient Element t;
    transient Element[] c;
    transient Element[] d;
    byte[][] dByte;

    //    public NIZK_Statement(Element[] a,Element[] b,Element[] x,Element[] y,Element gamma,Element t){
//        this.a =a;
//        this.b = b;
//        this.x =x;
//        this.y = y;
//        this.gamma =gamma;
//        this.t = t;
//    }
    public NIZK_Statement(Element[] a, Element[] s, Element[] y, Element gamma, Element t, Element[] d) {
        this.a = a;
        this.s = s;
        this.y = y;
        this.gamma = gamma;
        this.t = t;
        this.d = d;
        this.dByte = new byte[this.d.length][];
        for(int i=0;i<this.d.length;i++){
            this.dByte[i] = this.d[i].toBytes();
        }
    }

    public NIZK_Statement(Element[] b, Element[] r, Element[] x, Element gamma, Element t, int n) {
        this.b = b;
        this.r = r;
        this.x = x;
        this.gamma = gamma;
        this.t = t;
    }

    public Element[] getA() {
        return a;
    }

    public Element[] getB() {
        return b;
    }

    public Element getGamma() {
        return gamma;
    }

    public Element getT() {
        return t;
    }

    public Element[] getX() {
        return x;
    }

    public Element[] getY() {
        return y;
    }

    public Element[] getS() {
        return s;
    }

    public Element[] getR() {
        return r;
    }

    public Element[] getC() {
        return c;
    }

    public Element[] getD() {
        return d;
    }
}
