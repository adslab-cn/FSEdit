package basic.AAEQ;

import basic.utils.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;

/**
 * G. Fuchsbauer, C. Hanser, and D. Slamanig, “Structure-Preserving
 * Signatures on Equivalence Classes and Constant-Size Anonymous Cre-
 * dentials,” Journal of Cryptology, vol. 32, no. 2, pp. 498–546, Apr. 2019
 */
public class AAEQ {
    Pairing pairing;
    Element g, h;
    public Map<String, Element[]> msk;
    public  Map<String, Element[]> mpk;
    byte[] k;

    public void Setup(Pairing pairing, Element g, Element h, String[] U, int t, int L) {
        Map<String, Element[]> zxi = new HashMap<>();
        Map<String, Element[]> Zxi = new HashMap<>();
        for (String x : U) {
            Element[] zx = new Element[L];
            Element[] hzx = new Element[L];
            for (int i = 0; i < L; i++) {
                Element tm = pairing.getZr().newRandomElement().getImmutable();
                zx[i] = tm;
                hzx[i] = h.powZn(tm).getImmutable();
            }
            zxi.put(x, zx);
            Zxi.put(x, hzx);
        }
        this.pairing = pairing;
        this.msk = zxi;
        this.mpk = Zxi;
        this.g = g;
        this.h = h;
        this.k = "12345678910kkkkkkkkkk".getBytes();
    }

    public Element[] KGen(Map<String, Element[]> msk, String attr) {
        return msk.get(attr);
    }

    public Element[] Sign(Element[] skAttr, String attr, ArrayList<Element> M) {
        byte[] mi = M.get(0).toBytes();
        byte[] yByte = new byte[mi.length + k.length];
        System.arraycopy(k, 0, yByte, 0, k.length);
        System.arraycopy(mi, 0, yByte, k.length, mi.length);
        Element y = PairingUtils.MapByteArrayToGroup(pairing, attr.getBytes(), PairingUtils.PairingGroupType.Zr);
        Element Z1 = pairing.getG1().newOneElement().getImmutable();
        for (int i = 0; i < skAttr.length; i++) {
            Z1 = Z1.mul(M.get(i).powZn(skAttr[i])).getImmutable();
        }
        Z1 = Z1.powZn(y).getImmutable();

        Element Y1 = g.powZn(y.invert()).getImmutable();
        Element Y2 = h.powZn(y.invert()).getImmutable();
        Element V2 = PairingUtils.MapByteArrayToGroup(pairing, attr.getBytes(), PairingUtils.PairingGroupType.G2);
        V2 = V2.powZn(y.invert()).getImmutable();
        Element[] sigma = new Element[]{Z1, Y1, Y2, V2};
        return sigma;
    }

    public Element[] Sign(Element[] skAttr, String attr, ArrayList<Element> M,Element y) {
      Element Z1 = pairing.getG1().newOneElement().getImmutable();
        for (int i = 0; i < skAttr.length; i++) {
            Z1 = Z1.mul(M.get(i).powZn(skAttr[i])).getImmutable();
        }
        Z1 = Z1.powZn(y).getImmutable();

        Element Y1 = g.powZn(y.invert()).getImmutable();
        Element Y2 = h.powZn(y.invert()).getImmutable();
        Element V2 = PairingUtils.MapByteArrayToGroup(pairing, attr.getBytes(), PairingUtils.PairingGroupType.G2);
        V2 = V2.powZn(y.invert()).getImmutable();
        Element[] sigma = new Element[]{Z1, Y1, Y2, V2};
        return sigma;
    }


    public Element[] ChgRep(ArrayList<Element> M, Element[] sigma, Element mu) {
        Element phi = pairing.getZr().newRandomElement().getImmutable();
        Element Z1 = sigma[0].powZn(phi.mul(mu)).getImmutable();
        Element Y1 = sigma[1].powZn(phi.invert()).getImmutable();
        Element Y2 = sigma[2].powZn(phi.invert()).getImmutable();
        Element V2 = sigma[3].powZn(phi.invert()).getImmutable();
        Element[] sigmaP = new Element[]{Z1, Y1, Y2, V2};
        return sigmaP;
    }

    //不同的属性签名相同的消息
    public Element[] Agg(Map<String, Element[]> mpk, Map<String, Element[]> sigma, String[] attr) {
        if(sigma.size()==1){
            return sigma.get(attr[0]);
        }
        if(!sigma.get(attr[0])[1].isEqual(sigma.get(attr[1])[1])){
            System.out.println("cannot Agg");
        }
        Element Z1 = pairing.getG1().newOneElement().getImmutable();
        Element Y1 = sigma.get(attr[0])[1].getImmutable();
        Element Y2 = sigma.get(attr[1])[2].getImmutable();
        Element V2 = pairing.getG2().newOneElement().getImmutable();
        for (int i = 0; i < sigma.size(); i++) {
            Z1 = Z1.mul(sigma.get(attr[i])[0]).getImmutable();
            V2 = V2.mul(sigma.get(attr[i])[3]).getImmutable();
        }
        Element[] sigmaP = new Element[]{Z1, Y1, Y2, V2};
        return sigmaP;
    }

    public Boolean Verify(Map<String, Element[]> mpk, String[] attr, Element[] sigma, ArrayList<Element> M) {
        Element e_Y1_g2 = pairing.pairing(sigma[1], h).getImmutable();
        Element e_g1_Y2 = pairing.pairing(g, sigma[2]).getImmutable();
        boolean res1 = e_Y1_g2.isEqual(e_g1_Y2);

        Element e_Z1_Y2 = pairing.pairing(sigma[0], sigma[2]).getImmutable();
        Element e_g1_V2 = pairing.pairing(g, sigma[3]).getImmutable();
        Element H = pairing.getG2().newOneElement().getImmutable();
        for (int i = 0; i < attr.length; i++) {
            Element tmp = PairingUtils.MapByteArrayToGroup(pairing, attr[i].getBytes(), PairingUtils.PairingGroupType.G2);
            H = H.mul(tmp).getImmutable();
        }
        Element e_Y1_H = pairing.pairing(sigma[1], H).getImmutable();
        boolean res2 = e_Y1_H.isEqual(e_g1_V2);

        Element e_M_pk = pairing.getGT().newOneElement().getImmutable();
        for (int i = 0; i < M.size(); i++) {
            Element tmPK = pairing.getG2().newOneElement().getImmutable();
            for (int j = 0; j < attr.length; j++) {
                tmPK = tmPK.mul(mpk.get(attr[j])[i]).getImmutable();
            }
            e_M_pk = e_M_pk.mul(pairing.pairing(M.get(i), tmPK)).getImmutable();
        }
        boolean res3 = e_M_pk.isEqual(e_Z1_Y2);
        if (!res1) {
            System.out.println("AAEQ verify res1 error");
        }
        if (!res2) {
            System.out.println("AAEQ verify res2 error");
        }
        if (!res3) {
            System.out.println("AAEQ verify res3 error");
        }
        return true;
    }

    public ArrayList<Element> msgGhg(ArrayList<Element> M, Element mu) {
        ArrayList<Element> res = new ArrayList<>();
        for (int i = 0; i < M.size(); i++) {
            res.add(M.get(i).powZn(mu).getImmutable());
        }
        return res;
    }

    public int getLength(Element[] X){
        int len=0;
        for(int i=0;i<X.length;i++){
            len+=X[i].toBytes().length;
        }
        return len;
    }

    public int getLen( Map<String, Element[]> X){
        int len=0;
        for(String x:X.keySet()){
            Element[] tmp = X.get(x);
            for(int i=0;i<tmp.length;i++){
                len+=tmp[i].toBytes().length;
            }
        }
        return len;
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
        AAEQ aaeq = new AAEQ();
        aaeq.Setup(pairing, g, h, U, 3, L);
        Map<String, Element[]> mpk = aaeq.mpk;
        Map<String, Element[]> msk = aaeq.msk;
        Element[] skAttr1 = aaeq.KGen(msk, "1");
        Element[] skAttr2 = aaeq.KGen(msk, "2");
        Element[] sigma1 = aaeq.Sign(skAttr1, "1", M);
        Element[] sigma2 = aaeq.Sign(skAttr2, "2", M);
        Boolean res1 = aaeq.Verify(mpk,new String[]{"1"},sigma1,M);
        if (res1) {
            System.out.println("AAEQ verify ok1");
        }
        Boolean res2 = aaeq.Verify(mpk,new String[]{"2"},sigma2,M);
        if (res2) {
            System.out.println("AAEQ verify ok2");
        }
//chg测试
        Element mu = pairing.getZr().newRandomElement().getImmutable();
        Element[] sigma1P = aaeq.ChgRep(M, sigma1, mu);
        ArrayList<Element> MP = aaeq.msgGhg(M,mu);
        Boolean res4 = aaeq.Verify(mpk, new String[]{"1",},sigma1P,MP);
        if (res4) {
            System.out.println("AAEQ verify ok4");
        }
// Agg 测试
        Element y = pairing.getZr().newRandomElement().getImmutable();
        Element[] sigma11 = aaeq.Sign(skAttr1, "1", M,y);
        Element[] sigma21 = aaeq.Sign(skAttr2, "2", M,y);
        Map<String, Element[]> sigma = new HashMap<>();
        sigma.put("1",sigma11);
        sigma.put("2",sigma21);
        Element[] sigmaA = aaeq.Agg(mpk,sigma,new String[]{"1","2"});
        Boolean res3 = aaeq.Verify(mpk, new String[]{"1","2"},sigmaA,M);
        if (res3) {
            System.out.println("AAEQ verify ok3");
        }

    }
}
