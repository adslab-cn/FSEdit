package mytest.pass.TOABS;

import basic.algorithms.LagrangePolynomial;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;

import java.util.*;

public class TOABS_asymmetric {
    LagrangePolynomial lagrangePolynomial;
    Element msk;
    Map<Element, String> st = new HashMap<>();

    //���Դ���
    Element s;
    Element s_theTa;
    TOABSUserPrivateKey sk;
    TOABSPartSignature partSignature;

    public LagrangePolynomial getLagrangePolynomial() {
        return lagrangePolynomial;
    }

    public void setLagrangePolynomial(LagrangePolynomial lagrangePolynomial) {
        this.lagrangePolynomial = lagrangePolynomial;
    }

    public Element getMsk() {
        return msk;
    }

    public void setMsk(Element msk) {
        this.msk = msk;
    }

    public Map<Element, String> getSt() {
        return st;
    }

    public void setSt(Map<Element, String> st) {
        this.st = st;
    }

    public Element getS() {
        return s;
    }

    public void setS(Element s) {
        this.s = s;
    }

    public Element getS_theTa() {
        return s_theTa;
    }

    public void setS_theTa(Element s_theTa) {
        this.s_theTa = s_theTa;
    }

    public TOABSUserPrivateKey getSk() {
        return sk;
    }

    public void setSk(TOABSUserPrivateKey sk) {
        this.sk = sk;
    }

    public TOABSPartSignature getPartSignature() {
        return partSignature;
    }

    public void setPartSignature(TOABSPartSignature partSignature) {
        this.partSignature = partSignature;
    }

    public TOABSPublicKey setUp(Pairing pairing, Set<String> allAttr, int d) {
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element x = pairing.getZr().newRandomElement().getImmutable();
        Element g1 = g.powZn(x).getImmutable();
        Element g2 = pairing.getG2().newRandomElement().getImmutable();
        Element Z = pairing.pairing(g1, g2).getImmutable();
        Set<Element> U = new HashSet<>();//����ȫ��
        for (int i = 0; i < allAttr.size(); i++) {
            Element attr = pairing.getZr().newElement(i).getImmutable();
            U.add(attr);
        }
        Set<String> omigaHat = new HashSet<>();
        for (int i = 0; i < d - 1; i++) {
//            omigaHat.add(pairing.getZr().newElement(i + 101).getImmutable());
            omigaHat.add(String.valueOf(i + 101));
        }
        TOABSPublicKey toabsPublicKey = new TOABSPublicKey(g, g1, g2, Z, d, U, omigaHat);
        this.msk = x;
        return toabsPublicKey;
    }

    public TOABSUserPrivateKey keyGen(Pairing pairing, TOABSPublicKey mpk, Element msk, String id, Set<String> userAttr) {
        Element theTa = pairing.getZr().newRandomElement().getImmutable();
        Element x1 = pairing.getZr().newRandomElement().getImmutable();
        Element x2 = msk.sub(x1).getImmutable();
        lagrangePolynomial = new LagrangePolynomial(pairing, mpk.getD() - 1, x1);
        Set<String> resAttr = new HashSet<>();
        resAttr.addAll(mpk.getOmigaHat())      ;
        resAttr.addAll(userAttr);
        Map<String, Element> di0 = new HashMap<>();
        Map<String, Element> di1 = new HashMap<>();
        for (String attr : resAttr) {
            Element ri = pairing.getZr().newRandomElement().getImmutable();
            di1.put(attr, mpk.getG().powZn(ri).getImmutable());
            Element tempAttr = pairing.getZr().newElementFromBytes(attr.getBytes()).getImmutable();
            Element qi = lagrangePolynomial.evaluate(tempAttr).getImmutable();
            Element tmp = mpk.getG2().powZn(qi).mul( pairing.getG2().newElementFromBytes(attr.getBytes()).powZn(ri) ).getImmutable();
            di0.put(attr, tmp);
        }
        Element rSiTa = pairing.getZr().newRandomElement().getImmutable();
        Element d_theTa_1 = mpk.getG().powZn(rSiTa).getImmutable();
        Element d_theTa_0 = mpk.getG2().powZn(x2).mul( pairing.getG1().newElementFromBytes(theTa.toBytes()).powZn(rSiTa) ).getImmutable();
        TOABSUserPrivateKey toabsUserPrivateKey = new TOABSUserPrivateKey(di0, di1,theTa, d_theTa_0, d_theTa_1);
        st.put(theTa, id);
        this.sk = toabsUserPrivateKey;//����
        return toabsUserPrivateKey;
    }
    public Set<Element> getU(Set<Element> userAttr, Integer k, Set<Element> omigaStar){
        Set<Element> res = new HashSet<>();
        int num=0;
        for(Element i:userAttr){
            if(omigaStar.contains(i)){
                num++;
                res.add(i);
                if(num>=k){
                    break;
                }
            }
        }
        return res;

    }

    public TOABSPartSignature signOut(Pairing pairing, TOABSPublicKey mpk, TOABSUserPrivateKey ok, Set<String> userAttr, Integer k, Set<String> omigaStar) {
        Set<String> tmpOmigaP = new HashSet<>();
        tmpOmigaP.addAll(omigaStar);
        tmpOmigaP.retainAll(userAttr);//����
        Set<String> omigaP = new HashSet<>();
        if(tmpOmigaP.size()>k){
            int i=0;
            for (String t :tmpOmigaP){
                omigaP.add(t);
                i++;
                if (i >= (k)) {
                    break;
                }
            }
        }else if(tmpOmigaP.size()<k){
            System.out.println("user attr do not satisfy the threshold");
            return null;
        }
        Set<String> omigaHatP = new HashSet<>();
        int tmp = 0;
        for (String t : mpk.getOmigaHat()) {//ѡd-k��
            omigaHatP.add(t);
            tmp++;
            if (tmp >= (mpk.getD() - k)) {
                break;
            }
        }
        Set<String> omiga_0 = new HashSet<>();
        omiga_0.addAll(omigaStar);
        omiga_0.addAll(omigaHatP); //omigaStar �� omigaHatP
        Set<String> omiga_1 = new HashSet<>();
        omiga_1.addAll(omigaP);
        omiga_1.addAll(omigaHatP);//omigaHatP �� omigaP
        List tt = new ArrayList(omiga_1);
        Element[] omigaP_omigaHatP = new Element[omiga_1.size()];
        int i=0;
        for(String attr:omiga_1){
            omigaP_omigaHatP[i++] = pairing.getZr().newElementFromBytes(attr.getBytes()).getImmutable();
        }
//        List tt = new ArrayList(omiga_1);
//        Element[] omigaP_omigaHatP = (Element[]) tt.toArray(new Element[tt.size()]);
        Set<String> omiga_2 = new HashSet<>();
        omiga_2.addAll(omigaStar);
        omiga_2.addAll(omigaHatP);//omigaStar �� omigaHatP
        Set<String> omiga_3 = new HashSet<>();
        omiga_3.addAll(omigaStar);
        omiga_3.removeAll(omigaP);//omigaStar �� omigaP
        Element sigma_0P = pairing.getG1().newOneElement().getImmutable();
        Element t1 = pairing.getG2().newOneElement().getImmutable();//omigaHatP �� omigaP
        Element t2 = pairing.getG1().newOneElement().getImmutable();//omigaStar �� omigaHatP
        Map<String, Element> sigma_iP = new HashMap<>();
        for (String attr : omiga_0) {
            Element si = pairing.getZr().newRandomElement().getImmutable();
            Element g_si = mpk.getG().powZn(si).getImmutable();
            if (omiga_1.contains(attr)) {
                Element tempAttr = pairing.getZr().newElementFromBytes(attr.getBytes()).getImmutable();
                Element coefficient = LagrangePolynomial.calCoef(pairing, omigaP_omigaHatP, tempAttr).getImmutable();
                t1 = t1.mul( ok.getDi0().get(attr).powZn(coefficient) ).getImmutable();
                Element temp = ok.getDi1().get(attr).powZn(coefficient).getImmutable();
                sigma_iP.put(attr, temp.mul(g_si).getImmutable());
            }
            if (omiga_2.contains(attr)) {
                t2 = t2.mul( pairing.getG2().newElementFromBytes(attr.getBytes()).powZn(si) ).getImmutable();
            }
            if (omiga_3.contains(attr)) {
                sigma_iP.put(attr, g_si);
            }
        }
        sigma_0P = t1.mul(t2).getImmutable();
        TOABSPartSignature partSignature = new TOABSPartSignature(sigma_0P, sigma_iP);
        this.partSignature = partSignature;
        return partSignature;
    }

    public TOABSSignature sign(Pairing pairing, TOABSPublicKey mpk, TOABSUserPrivateKey sk, byte[] M, TOABSPartSignature partSignature) {
        Element s = pairing.getZr().newRandomElement().getImmutable();
        Element sTheta = pairing.getZr().newRandomElement().getImmutable();
        Element Hsita = pairing.getG2().newElementFromBytes(sk.getTheTa().toBytes()).powZn(sTheta).getImmutable();
        Element Hm = pairing.getG2().newElementFromBytes(M).powZn(s).getImmutable();//as
        Element sigma_0 = sk.getD_theTa_0().mul(Hsita).mul( partSignature.getSigma_0() ).mul(Hm).getImmutable();
        Element sigma_theTa =  sk.getD_theTa_1().mul( mpk.getG().powZn(sTheta)).getImmutable();
        Element sigma_n = mpk.getG().powZn(s).getImmutable();
        Map<String, Element> sigma_i = partSignature.getSigma_i();
        sigma_i.put(new String(sk.getTheTa().toBytes()), sigma_theTa);

        TOABSSignature toabsSignature = new TOABSSignature();
        toabsSignature.setSigma_0(sigma_0);
        toabsSignature.setSigma_n(sigma_n);
        toabsSignature.setSigma_i(sigma_i);
        toabsSignature.setTheTa(sk.getTheTa());
        this.s =s;
        this.s_theTa =sTheta;
        return toabsSignature;
    }

    public Integer verify(Pairing pairing, TOABSPublicKey mpk, TOABSSignature toabsSignature, byte[] M) {
        Element molecule = pairing.pairing(mpk.getG(), toabsSignature.getSigma_0());//����
        //����
//        Element temp = sk.getD_theTa_0().mul(partSignature.getSigma_0()).mul( pairing.getG1().newElementFromBytes(sk.getTheTa().toBytes()).powZn(s_theTa)).mul(pairing.getG1().newElementFromBytes(M).powZn(s)).getImmutable();
//        if(pairing.pairing(mpk.getG(),temp).isEqual(molecule)){
//            System.out.println("fenzi ok");
//        }else {
//            System.out.println("fenzi no");
//        }
        Element Hm = pairing.getG2().newElementFromBytes(M).getImmutable();//as
        Element right = pairing.pairing(toabsSignature.getSigma_n(), Hm).getImmutable();//��ĸ�Ҳ���
        //����
//        Element temp1 = pairing.pairing(mpk.getG().powZn(s),pairing.getG1().newElementFromBytes(M));
//        if(temp1.isEqual(right)){
//            System.out.println("right ok");
//        }else {
//            System.out.println("tight no");
//        }
        Element left = pairing.getGT().newOneElement().getImmutable();//��ĸ�󲿷�
        for (String attr : toabsSignature.getSigma_i().keySet()) {
            Element Hi = pairing.getG2().newElementFromBytes(attr.getBytes()).getImmutable();
            Element tmp = pairing.pairing(toabsSignature.getSigma_i().get(attr), Hi).getImmutable();
            left = left.mul(tmp).getImmutable();
        }
        Element denominator = left.mul(right).getImmutable();//��ĸ
        Element result = molecule.div(denominator).getImmutable();
        if (result.isEqual(mpk.getZ())) {
            System.out.println("toabs verify success");
            return 1;//��֤�ɹ�
        } else {
            System.out.println("toabs verify fail");
            return 0;//��֤ʧ��
        }
    }

    public String trace(Map<Element, String> st, TOABSSignature toabsSignature) {
        Element theTa = toabsSignature.getTheTa();
        if (st.get(theTa) != null) {
            return st.get(theTa);
        } else {
            return null;
        }
    }
}
