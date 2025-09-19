package mytest.pass.TOABS;

import it.unisa.dia.gas.jpbc.Element;

import java.util.Set;


public class TOABSPublicKey {
    Element g;
    Element g1;
    Element g2;
    Element Z ;
    Integer d;
    Set<Element> U;
    Set<String> omigaHat;

    public TOABSPublicKey( Element g,Element g1,Element g2,Element Z,Integer d,Set<Element> U,Set<String> omigaHat){
        this.g = g;
        this.g1 = g1;
        this.g2 = g2;
        this.Z = Z;
        this.d = d;
        this.U = U;
        this.omigaHat = omigaHat;
    }

    public Element getG() {
        return g;
    }

    public void setG(Element g) {
        this.g = g;
    }

    public Element getG1() {
        return g1;
    }

    public void setG1(Element g1) {
        this.g1 = g1;
    }

    public Element getG2() {
        return g2;
    }

    public void setG2(Element g2) {
        this.g2 = g2;
    }

    public Element getZ() {
        return Z;
    }

    public void setZ(Element z) {
        Z = z;
    }

    public Integer getD() {
        return d;
    }

    public void setD(Integer d) {
        this.d = d;
    }

    public Set<Element> getU() {
        return U;
    }

    public void setU(Set<Element> u) {
        U = u;
    }

    public Set<String> getOmigaHat() {
        return omigaHat;
    }

    public void setOmigaHat(Set<String> omigaHat) {
        this.omigaHat = omigaHat;
    }
}
