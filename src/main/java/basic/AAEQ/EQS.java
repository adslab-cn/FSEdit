package basic.AAEQ;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import java.util.ArrayList;


/* Structure-Preserving Signatures on Equivalence Classes and Constant-Size Anonymous Credentials,2019*/
public class EQS {
    Pairing pairing;
    Element g, h;
    public  Element[] msk;
    public  Element[] mpk;

    public void Setup(Pairing pairing, Element g, Element h, int L) {
            Element[] zx = new Element[L];
            Element[] hzx = new Element[L];
            for (int i = 0; i < L; i++) {
                Element tm = pairing.getZr().newRandomElement().getImmutable();
                zx[i] = tm;
                hzx[i] = h.powZn(tm).getImmutable();
            }

        this.pairing = pairing;
        this.g = g;
        this.h = h;
        this.msk = zx;
        this.mpk =hzx;
    }

    public Element[] Sign(Element[] skAttr, ArrayList<Element> M) {
        Element y =pairing.getZr().newRandomElement().getImmutable();
        Element Z1 = pairing.getG1().newOneElement().getImmutable();
        for (int i = 0; i < skAttr.length; i++) {
            Z1 = Z1.mul(M.get(i).powZn(skAttr[i])).getImmutable();
        }
        Z1 = Z1.powZn(y).getImmutable();

        Element Y1 = g.powZn(y.invert()).getImmutable();
        Element Y2 = h.powZn(y.invert()).getImmutable();
        Element[] sigma = new Element[]{Z1, Y1, Y2,};
        return sigma;
    }


    public Element[] ChgRep(ArrayList<Element> M, Element[] sigma, Element mu) {
        Element phi = pairing.getZr().newRandomElement().getImmutable();
        Element Z1 = sigma[0].powZn(phi.mul(mu)).getImmutable();
        Element Y1 = sigma[1].powZn(phi.invert()).getImmutable();
        Element Y2 = sigma[2].powZn(phi.invert()).getImmutable();
        Element[] sigmaP = new Element[]{Z1, Y1, Y2};
        return sigmaP;
    }

    public Boolean Verify(Element[] mpk, Element[] sigma, ArrayList<Element> M) {
        Element e_Y1_g2 = pairing.pairing(sigma[1], h).getImmutable();
        Element e_g1_Y2 = pairing.pairing(g, sigma[2]).getImmutable();
        boolean res1 = e_Y1_g2.isEqual(e_g1_Y2);

        Element e_Z1_Y2 = pairing.pairing(sigma[0], sigma[2]).getImmutable();

        Element e_M_pk = pairing.getGT().newOneElement().getImmutable();
        for (int i = 0; i < M.size(); i++) {
            e_M_pk = e_M_pk.mul(pairing.pairing(M.get(i), mpk[i])).getImmutable();
        }
        boolean res2 = e_M_pk.isEqual(e_Z1_Y2);
        if (!res1) {
            System.out.println("EQS verify res1 error");
        }
        if (!res2) {
            System.out.println("EQS verify res2 error");
        }

        return true;
    }


    public int getLength(Element[] X){
        int len=0;
        for(int i=0;i<X.length;i++){
            len+=X[i].toBytes().length;
        }
        return len;
    }


    public ArrayList<Element> msgGhg(ArrayList<Element> M, Element mu) {
        ArrayList<Element> res = new ArrayList<>();
        for (int i = 0; i < M.size(); i++) {
            res.add(M.get(i).powZn(mu).getImmutable());
        }
        return res;
    }


    public static void main(String[] args) {
        Pairing pairing = PairingFactory.getPairing("params/MNT224.properties");
        String[] U = new String[]{"1", "2", "3"};
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        int L = 3;
        ArrayList<Element> M = new ArrayList<>();
        for (int i = 0; i < L; i++) {
            M.add(pairing.getG1().newRandomElement().getImmutable());
        }
        EQS aaeq = new EQS();
        aaeq.Setup(pairing, g, h, L);
        Element[] mpk = aaeq.mpk;
        Element[] msk = aaeq.msk;
        Element[] sigma1 = aaeq.Sign(msk, M);
        Element[] sigma2 = aaeq.Sign(msk, M);
        Boolean res1 = aaeq.Verify(mpk,sigma1,M);
        if (res1) {
            System.out.println("EQS verify ok1");
        }
        Boolean res2 = aaeq.Verify(mpk,sigma2,M);
        if (res2) {
            System.out.println("EQS verify ok2");
        }
//chg测试
        Element mu = pairing.getZr().newRandomElement().getImmutable();
        Element[] sigma1P = aaeq.ChgRep(M, sigma1, mu);
        ArrayList<Element> MP = aaeq.msgGhg(M,mu);
        Boolean res4 = aaeq.Verify(mpk,sigma1P,MP);
        if (res4) {
            System.out.println("EQS verify ok4");
        }

    }

}
