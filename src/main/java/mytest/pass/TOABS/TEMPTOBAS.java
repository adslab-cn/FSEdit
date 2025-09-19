package mytest.pass.TOABS;

public class TEMPTOBAS {
//    LagrangePolynomial lagrangePolynomial;
//    Element msk;
//    Map<Element, String> st = new HashMap<>();
//
//    //���Դ���
//    Element s;
//    Element s_theTa;
//    TOABSUserPrivateKey sk;
//    TOABSPartSignature partSignature;
//
//    public TOABSPublicKey setUp(Pairing pairing, Set<String> allAttr, int d) {
//        Element g = pairing.getG1().newRandomElement().getImmutable();
//        Element x = pairing.getZr().newRandomElement().getImmutable();
//        Element g1 = g.powZn(x).getImmutable();
//        Element g2 = pairing.getG1().newRandomElement().getImmutable();
//        Element Z = pairing.pairing(g1, g2).getImmutable();
//        Set<Element> U = new HashSet<>();//����ȫ��
//        for (int i = 0; i < allAttr.size(); i++) {
//            Element attr = pairing.getZr().newElement(i).getImmutable();
//            U.add(attr);
//        }
//        Set<Integer> omigaHat = new HashSet<>();
//        for (int i = 0; i < d - 1; i++) {
//            omigaHat.add(i + 101);
//        }
//        TOABSPublicKey toabsPublicKey = new TOABSPublicKey(g, g1, g2, Z, d, U, omigaHat);
//        this.msk = x;
//        return toabsPublicKey;
//    }
//
//    public TOABSUserPrivateKey keyGen(Pairing pairing, TOABSPublicKey mpk, Element msk, String id, Set<Integer> userAttr) {
//        Element theTa = pairing.getZr().newRandomElement().getImmutable();
//        Element x1 = pairing.getZr().newRandomElement().getImmutable();
//        Element x2 = msk.sub(x1).getImmutable();
//        lagrangePolynomial = new LagrangePolynomial(pairing, mpk.getD() - 1, x1);
//        Set<Integer> resAttr = new HashSet<>();
//        resAttr.addAll(mpk.getOmigaHat())      ;
//        resAttr.addAll(userAttr);
//        Map<Integer, Element> di0 = new HashMap<>();
//        Map<Integer, Element> di1 = new HashMap<>();
//        for (Integer attr : resAttr) {
//            Element ri = pairing.getZr().newRandomElement().getImmutable();
//            di1.put(attr, mpk.getG().powZn(ri).getImmutable());
//            Element tmpAttr = pairing.getZr().newElement(attr).getImmutable();
//            Element qi = lagrangePolynomial.evaluate(tmpAttr).getImmutable();
//            Element tmp = mpk.getG2().powZn(qi).mul( pairing.getG1().newElementFromBytes(String.valueOf(attr).getBytes()).powZn(ri) ).getImmutable();
//            di0.put(attr, tmp);
//        }
//        Element rSiTa = pairing.getZr().newRandomElement().getImmutable();
//        Element d_theTa_1 = mpk.getG().powZn(rSiTa).getImmutable();
//        Element d_theTa_0 = mpk.getG2().powZn(x2).mul( pairing.getG1().newElementFromBytes(theTa.toBytes()).powZn(rSiTa) ).getImmutable();
//        TOABSUserPrivateKey toabsUserPrivateKey = new TOABSUserPrivateKey(di0, di1,theTa, d_theTa_0, d_theTa_1);
//        st.put(theTa, id);
//        this.sk = toabsUserPrivateKey;//����
//        return toabsUserPrivateKey;
//    }
//    public Set<Element> getU( Set<Element> userAttr, Integer k, Set<Element> omigaStar){
//        Set<Element> res = new HashSet<>();
//        int num=0;
//        for(Element i:userAttr){
//            if(omigaStar.contains(i)){
//                num++;
//                res.add(i);
//                if(num>=k){
//                    break;
//                }
//            }
//        }
//        return res;
//
//    }
//
//    public TOABSPartSignature signOut(Pairing pairing, TOABSPublicKey mpk, TOABSUserPrivateKey ok, Set<Integer> userAttr, Integer k, Set<Integer> omigaStar) {
//        Set<Integer> tmpOmigaP = new HashSet<>();
//        tmpOmigaP.addAll(omigaStar);
//        tmpOmigaP.retainAll(userAttr);//����
//        Set<Integer> omigaP = new HashSet<>();
//        if(tmpOmigaP.size()>k){
//            int i=0;
//            for (Integer t :tmpOmigaP){
//                omigaP.add(t);
//                i++;
//                if (i >= (k)) {
//                    break;
//                }
//            }
//        }else {
//            System.out.println("user attr do not satisfy the threshold");
//            return null;
//        }
//        Set<Integer> omigaHatP = new HashSet<>();
//        int tmp = 0;
//        for (Integer t : mpk.getOmigaHat()) {//ѡd-k��
//            omigaHatP.add(t);
//            tmp++;
//            if (tmp >= (mpk.getD() - k)) {
//                break;
//            }
//        }
////        int num = omigaStar.size() + omigaHatP.size();
//        Set<Integer> omiga_0 = omigaStar;
//        omiga_0.addAll(omigaP); //omigaStar �� omigaP
//        Set<Integer> omiga_1 = omigaP;
//        omiga_1.addAll(omigaHatP);//omigaHatP �� omigaP
//        Element[] omigaP_omigaHatP = new Element[omiga_1.size()];
//        int i=0;
//        for(Integer t:omiga_1){
//            omigaP_omigaHatP[i++] = pairing.getZr().newElement(i).getImmutable();
//        }
////        List tt = new ArrayList(omiga_1);
////        Element[] omigaP_omigaHatP = (Element[]) tt.toArray(new Element[tt.size()]);
//        Set<Integer> omiga_2 = omigaStar;
//        omiga_2.addAll(omigaHatP);//omigaStar �� omigaHatP
//        Set<Integer> omiga_3 = omigaStar;
//        omiga_2.removeAll(omigaP);//omigaStar �� omigaP
//        Element sigma_0P = pairing.getG1().newOneElement().getImmutable();
//        Element t1 = pairing.getG1().newOneElement().getImmutable();//omigaHatP �� omigaP
//        Element t2 = pairing.getG1().newOneElement().getImmutable();//omigaStar �� omigaHatP
//        Map<Integer, Element> sigma_iP = new HashMap<>();
//        for (Integer attr : omiga_0) {
//            Element si = pairing.getZr().newRandomElement().getImmutable();
//            Element g_si = mpk.getG().powZn(si).getImmutable();
//            if (omiga_1.contains(attr)) {
//                Element tmpAttr = pairing.getZr().newElement(attr).getImmutable();;
//                Element coefficient = LagrangePolynomial.calCoef(pairing, omigaP_omigaHatP, tmpAttr).getImmutable();
//                t1 = t1.mul( ok.getDi0().get(attr).powZn(coefficient) ).getImmutable();
//                Element temp = ok.getDi1().get(attr).powZn(coefficient).getImmutable();
//                sigma_iP.put(attr, temp.mul(g_si).getImmutable());
//            }
//            if (omiga_2.contains(attr)) {
//                t2 = t2.mul( pairing.getG1().newElementFromBytes(String.valueOf(attr).getBytes()).powZn(si) ).getImmutable();
//            }
//            if (omiga_3.contains(attr)) {
//                sigma_iP.put(attr, g_si);
//            }
//        }
//        sigma_0P = t1.mul(t2).getImmutable();
//        TOABSPartSignature partSignature = new TOABSPartSignature(sigma_0P, sigma_iP);
//        this.partSignature = partSignature;
//        return partSignature;
//    }
//
//    public TOABSSignature sign(Pairing pairing, TOABSPublicKey mpk, TOABSUserPrivateKey sk, byte[] M, TOABSPartSignature partSignature) {
//        Element s = pairing.getZr().newRandomElement().getImmutable();
//        Element sTheta = pairing.getZr().newRandomElement().getImmutable();
//        Element Hsita = pairing.getG1().newElementFromBytes(sk.getTheTa().toBytes()).powZn(sTheta).getImmutable();
//        Element Hm = pairing.getG1().newElementFromBytes(M).powZn(s).getImmutable();
//        Element sigma_0 = sk.getD_theTa_0().mul(Hsita).mul( partSignature.getSigma_0() ).mul(Hm).getImmutable();
//        Element sigma_theTa =  sk.getD_theTa_1().mul( mpk.getG().powZn(sTheta)).getImmutable();
//        Element sigma_n = mpk.getG().powZn(s).getImmutable();
//        Map<Integer, Element> sigma_i = partSignature.getSigma_i();
//        sigma_i.put(sk.getTheTa(), sigma_theTa);
//        TOABSSignature toabsSignature = new TOABSSignature(sigma_0, sigma_n, sigma_i, sk.getTheTa());
//
//        this.s =s;
//        this.s_theTa =sTheta;
//        return toabsSignature;
//    }
//
//    public Integer verify(Pairing pairing, TOABSPublicKey mpk, TOABSSignature toabsSignature, byte[] M) {
//        Element molecule = pairing.pairing(mpk.getG(), toabsSignature.getSigma_0());//����
////        Element temp = sk.getD_theTa_0().mul(partSignature.getSigma_0()).mul( pairing.getG1().newElementFromBytes(sk.getTheTa().toBytes()).powZn(s_theTa)).mul(pairing.getG1().newElementFromBytes(M).powZn(s)).getImmutable();
////        if(pairing.pairing(mpk.getG(),temp).isEqual(molecule)){
////            System.out.println("fenzi ok");
////        }else {
////            System.out.println("fenzi no");
////        }
//        Element Hm = pairing.getG1().newElementFromBytes(M).getImmutable();
//        Element right = pairing.pairing(toabsSignature.getSigma_n(), Hm).getImmutable();//��ĸ�Ҳ���
////        Element temp = pairing.pairing(mpk.getG().powZn(s),pairing.getG1().newElementFromBytes(M));
////        if(temp.isEqual(right)){
////            System.out.println("right ok");
////        }else {
////            System.out.println("tight no");
////        }
//
//        Element left = pairing.getGT().newOneElement().getImmutable();//��ĸ�󲿷�
//        for (Element attr : toabsSignature.getSigma_i().keySet()) {
//            Element Hi = pairing.getG1().newElementFromBytes(attr.toBytes()).getImmutable();
//            Element tmp = pairing.pairing(toabsSignature.getSigma_i().get(attr), Hi).getImmutable();
//            left = left.mul(tmp).getImmutable();
//        }
//        Element denominator = left.mul(right).getImmutable();//��ĸ
//        Element result = molecule.div(denominator).getImmutable();
//        if (result.isEqual(mpk.getZ())) {
//            System.out.println("verify success");
//            return 1;//��֤�ɹ�
//        } else {
//            System.out.println("verify fail");
//            return 0;//��֤ʧ��
//        }
//    }
//
//    public String trace(Map<Element, String> st, TOABSSignature toabsSignature) {
//        Element theTa = toabsSignature.getTheTa();
//        if (st.get(theTa) != null) {
//            return st.get(theTa);
//        } else {
//            return null;
//        }
//    }
}
