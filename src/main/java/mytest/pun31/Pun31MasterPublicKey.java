package mytest.pun31;

import it.unisa.dia.gas.jpbc.Element;


public class Pun31MasterPublicKey {
    private Element g ;
    private Element h;
    private Element u ;
    private Element v;
    private Element w ;
    private Element eggAlpha;
    private Element gBeta;
    private BloomFilter bloomFilter;
    private Element gp ;//asymetric
    public Pun31MasterPublicKey(){}
    public Pun31MasterPublicKey(Element g ,Element h ,Element u ,Element v ,Element w ,Element eggAlpha,Element gBeta,BloomFilter bloomFilter ){
            this.g =g;
        this.h =h;
        this.u =u;
        this.v =v;
        this.w =w;
        this.eggAlpha =eggAlpha;
        this.gBeta =gBeta;
        this.bloomFilter =bloomFilter;
    }
    public Pun31MasterPublicKey(Element g ,Element gp,Element h ,Element u ,Element v ,Element w ,Element eggAlpha,Element gBeta,BloomFilter bloomFilter ){
        this.g =g;
        this.gp =gp;
        this.h =h;
        this.u =u;
        this.v =v;
        this.w =w;
        this.eggAlpha =eggAlpha;
        this.gBeta =gBeta;
        this.bloomFilter =bloomFilter;
    }
    public Element getG() {
        return g;
    }

    public void setG(Element g) {
        this.g = g;
    }

    public Element getGp() {
        return gp;
    }

    public void setGp(Element gp) {
        this.gp = gp;
    }
    public Element getH() {
        return h;
    }

    public void setH(Element h) {
        this.h = h;
    }

    public Element getU() {
        return u;
    }

    public void setU(Element u) {
        this.u = u;
    }

    public Element getV() {
        return v;
    }

    public void setV(Element v) {
        this.v = v;
    }

    public Element getW() {
        return w;
    }

    public void setW(Element w) {
        this.w = w;
    }

    public Element getEggAlpha() {
        return eggAlpha;
    }

    public void setEggAlpha(Element eggAlpha) {
        this.eggAlpha = eggAlpha;
    }

    public Element getGBeta() {
        return gBeta;
    }

    public void setGBeta(Element gBeta) {
        this.gBeta = gBeta;
    }

    public BloomFilter getBloomFilter() {
        return bloomFilter;
    }

    public void setBloomFilter(BloomFilter bloomFilter) {
        this.bloomFilter = bloomFilter;
    }
}
