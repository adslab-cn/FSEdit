package fceds.tabs.SubGD;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;

/**
 * used for subgroup decision assumption
 */
public class CRS_subGD {
    Pairing pairing;
    Element P;//the Generators of group
    Element U;
    public CRS_subGD(Pairing pairing){
        Element P = pairing.getG1().newRandomElement().getImmutable();
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element U = P.mulZn(r).getImmutable();

        this.pairing =pairing;
        this.P = P;
        this.U = U;

    }

    public Pairing getPairing() {
        return pairing;
    }

    //    public Element getP() {
//        return P;
//    }
//
//    public Element getU() {
//        return U;
//    }
    public Vector getP() {
        return new Vector(new Element[]{P});
    }

    public Vector getU() {
        return new Vector(new Element[]{U});
    }

    public Element getP_() {
        return P;
    }

    public Element getU_() {
        return U;
    }

}
