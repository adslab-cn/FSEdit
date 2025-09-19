package p3s.pch.abe.Parameters;

import it.unisa.dia.gas.jpbc.Element;

import java.util.ArrayList;

public class MasterSecretKey_FAME  {
    ArrayList<Element> A;

    ArrayList<Element> B;
    Element g1;
    Element g2;

    ArrayList<Element> g_w;

    public MasterSecretKey_FAME(ArrayList<Element> a, ArrayList<Element> b, Element g1, Element g2, ArrayList<Element> g_w) {
        A = a;
        B = b;
        this.g1 = g1;
        this.g2 = g2;
        this.g_w = g_w;
    }

    public ArrayList<Element> getA() {
        return A;
    }

    public ArrayList<Element> getB() {
        return B;
    }

    public Element getg1() {
        return g1;
    }
    public Element getg2() {
        return g2;
    }

    public ArrayList<Element> getG_w() {
        return g_w;
    }
}
