package mytest.pun2018;

//import cn.edu.buaa.crypto.access.AccessControlEngine;
//import cn.edu.buaa.crypto.access.AccessControlParameter;
//import cn.edu.buaa.crypto.access.UnsatisfiedAccessControlException;
//import cn.edu.buaa.crypto.access.lsss.LSSSPolicyParameter;
//import cn.edu.buaa.crypto.access.lsss.lw10.LSSSLW10Engine;
//import cn.edu.buaa.crypto.access.parser.ParserUtils;
//import cn.edu.buaa.crypto.access.parser.PolicySyntaxException;
//import cn.edu.buaa.crypto.algebra.algorithms.LagrangePolynomial;

//@AllArgsConstructor
//@NoArgsConstructor
//@Setter
//@Getter
public class Pun2018 {
//    LagrangePolynomial lagrangePolynomial;
//    //    public AccessControlEngine accessControlEngine = AccessTreeEngine.getInstance();
//    public AccessControlEngine accessControlEngine = LSSSLW10Engine.getInstance();
//    AccessControlParameter accessControlParameter;
//    Integer nMax;//lsss�е��е�����
//    Integer row;//lsss�е��е�����
//    Element msk;
//    String[] rhos;
//
//    //������ȷ��
//    Element beta;
//    Element ra;
//    Element s;
//
//    public Pun2018PublicKey setUp(Pairing curveParams, Integer nMax, Element[] d) {
//        Element alpha = curveParams.getZr().newRandomElement().getImmutable();
//        Element beta = curveParams.getZr().newRandomElement().getImmutable();
//        Element g = curveParams.getG1().newRandomElement().getImmutable();
//        Element gAlpha = g.powZn(alpha).getImmutable();
//        Element gBeta = g.powZn(beta).getImmutable();
//        this.beta =beta;
//        Element eggAlpha = curveParams.pairing(g, g).powZn(alpha).getImmutable();
//        //hjx
//        Map<String, Element> hjx = new HashMap<String, Element>();
//        String a, b;
//        for (int j = 0; j < nMax; j++) {
//            a = String.valueOf(j);
//            for (int attr = 0; attr < d.length; attr++) {
//                b = String.valueOf(attr);
//                String c = a + b;
//                hjx.put(c, curveParams.getG1().newRandomElement().getImmutable());
//            }
//        }
//        //gqx
//        Element zeroValue = beta;
//        Map<String, Element> gqx = new HashMap<>();
//        lagrangePolynomial = new LagrangePolynomial(curveParams, d.length, zeroValue);
//        for (int i = 0; i < d.length; i++) {
//            Element gqi = g.powZn(lagrangePolynomial.evaluate(d[i])).getImmutable();
//            gqx.put(String.valueOf(i), gqi);
//        }
//        //to
//        Element t0 = curveParams.getZr().newElement(100).getImmutable();
//        Pun2018PublicKey publicKey = new Pun2018PublicKey(g, eggAlpha, gBeta, gqx, hjx, t0);
//        msk = gAlpha;
//        return publicKey;
//    }
//
//    public Pun2018UserKey keyGen(Pairing curveParams, Pun2018PublicKey publicKey, Element msk, String[] attributes) {
//        Map<String, Element> D1s = new HashMap<String, Element>();
//        Map<String, Element> D2s = new HashMap<String, Element>();
//        List<Element> ri = new ArrayList<Element>();
//        Element ra = curveParams.getZr().newRandomElement().getImmutable();
//        this.ra =ra;
//        //sk����
//        for (Integer i = 0; i < this.nMax; i++) {
//            ri.add(curveParams.getZr().newRandomElement().getImmutable());
//        }
//        Element D = msk.mul( publicKey.getGBeta().powZn(ri.get(0).add(ra)) ).getImmutable();
//        for (Integer i = 0; i < this.nMax; i++) {
//            D1s.put(String.valueOf(i), publicKey.getG().powZn(ri.get(i)).getImmutable());
//        }
//        for (String attribute : attributes) {
//            Element temp = curveParams.getG1().newOneElement().getImmutable();
//            for (Integer j = 0; j < this.nMax; j++) {
//                String c = j.toString() + attribute;
////                System.out.println(c+" attr: "+attribute +" j: "+j);
//                temp = temp.mul(publicKey.getHjx().get(c).powZn(ri.get(j)));
//
//            }
//            D2s.put(attribute, temp.getImmutable());
//        }
//        //gqt0,�ⲿ��Ӧ����TA����V(H(t0))
//        Element gqt0 = publicKey.getG().powZn( lagrangePolynomial.evaluate(publicKey.getT0()) ).getImmutable();
//        //kp0����
//        Element r = curveParams.getZr().newRandomElement().getImmutable();
//        Element KP01 = publicKey.getGBeta().powZn(r.add(ra)).getImmutable();
//        Element KP02 = gqt0.powZn(r).getImmutable();
//        Element KP03 = publicKey.getG().powZn(r).getImmutable();
//        Element KP04 = publicKey.getT0().getImmutable();
//        Map<String, Pun2018PunctureKey> punctureKeyParameterMap = new HashMap<>();
//        punctureKeyParameterMap.put(String.valueOf(0), new Pun2018PunctureKey(KP01, KP02, KP03, KP04));
//        Pun2018UserKey res = new Pun2018UserKey(D, D1s, D2s, punctureKeyParameterMap, attributes);
//        return res;
//    }
//
//    public Pun2018CipherText encrypt(Pairing pairing, Pun2018PublicKey publicKey, String accessPolicy, Element message) throws PolicySyntaxException {
//        int[][] accessPolicyIntArrays = ParserUtils.GenerateAccessPolicy(accessPolicy);
//        String[] attrs = ParserUtils.GenerateRhos(accessPolicy);//���Ա�ɷ�������Ҷ�ӽڵ������.������accessPolicy�а���������
//        accessControlParameter = accessControlEngine.generateAccessControl(accessPolicyIntArrays, attrs);
//        LSSSPolicyParameter lsss = (LSSSPolicyParameter) accessControlParameter;
//        rhos = lsss.getRhos();//�����±�i��ʾLSSS���У������±�[i]��Ӧ��ֵ��ʾLSSS�е�i�ж�Ӧ������
//        this.nMax = lsss.getColumn();
//        this.row = lsss.getRow();
//        Element s = pairing.getZr().newRandomElement().getImmutable();
//        this.s = s.duplicate();
//        Element sessionKey = publicKey.getEggAlpha().powZn(s).getImmutable();
//        Element C0 = sessionKey.mul(message).getImmutable();
//        Element C1 = publicKey.getG().powZn(s).getImmutable();
//        Map<String, Element> lambdas = accessControlEngine.punctureSecretSharing(pairing, s, accessControlParameter);
//        Map<String, Element> C2s = new HashMap<String, Element>();
//        Map<String, Element> C3s = new HashMap<String, Element>();
//
//        Element gAalamda, temp;
//        //LSSS������row*column�ĸ���
////        for(String attr: lambdas.keySet()){
////            for(int j=0;j< this.nMax;j++){
////                gAalamda = publicKey.getGBeta().powZn(lambdas.get(attr)).getImmutable();
////                String c1 = String.valueOf(j)+attr;
////                System.out.println(c1);
////                temp = gAalamda.mul(publicKey.getHjx().get(c1).powZn(s.negate())).getImmutable();  //????Hjx�е�����,����������
////                String c = attr+String.valueOf(j);
////                C2s.put(c, temp);
////            }
////        }
//        for (int i = 0; i < row; i++) {
//            for (int j = 0; j < this.nMax; j++) {
//                String c = String.valueOf(i) + String.valueOf(j);
//                gAalamda = publicKey.getGBeta().powZn(lambdas.get(c)).getImmutable();
//                String c1 = String.valueOf(j) + rhos[i];
//                temp = gAalamda.mul( publicKey.getHjx().get(c1).powZn(s.negate()) ).getImmutable();  //????Hjx�е�����,����������,��Ϊ��ҪLSSS�����е�i�ж�Ӧ������
//                C2s.put(c, temp);
//            }
//        }
//        //��ǩ����d
//        for (int i = 0; i < publicKey.getGqx().size(); i++) {
//            Element C3 = publicKey.getGqx().get(String.valueOf(i)).powZn(s).getImmutable();
//            C3s.put(String.valueOf(i), C3);
//        }
//        Pun2018CipherText res = new Pun2018CipherText(C0, C1, C2s, C3s);
//        return res;
//    }
//
//    public Map<String, Pun2018PunctureKey> punture(Pairing pairing, Pun2018PublicKey publicKeyParameter, Map<String, Pun2018PunctureKey> KPi, Element tag) {
//        Map<String, Pun2018PunctureKey> res = KPi;
//        Element r0 = pairing.getZr().newRandomElement().getImmutable();
//        Element r1 = pairing.getZr().newRandomElement().getImmutable();
//        Element lamda_ = pairing.getZr().newRandomElement().getImmutable();
//        //����KP0
//        Pun2018PunctureKey kp0 = KPi.get(String.valueOf(0));
//        Element KP01_ = kp0.getKP01().mul( publicKeyParameter.getGBeta().powZn(r0.sub(lamda_)) ).getImmutable();
//        //���̣�����gqt0�����������¼���Ľ��!!!����ȷ��gqt0��λ�ȡ!!!
//        Element gqt0 = publicKeyParameter.getG().powZn( lagrangePolynomial.evaluate(publicKeyParameter.getT0()) ).getImmutable();
//        Element KP02_ = kp0.getKP02().mul( gqt0.powZn(r0) ).getImmutable();
//        Element KP03_ = kp0.getKP03().mul( publicKeyParameter.getG().powZn(r0) ).getImmutable();
//        Element KP04_ = kp0.getKP04().getImmutable();
//        res.put(String.valueOf(0), new Pun2018PunctureKey(KP01_, KP02_, KP03_, KP04_));
//        //����KPi
//        Element KPi1 = publicKeyParameter.getGBeta().powZn(lamda_.add(r1)).getImmutable();
//        Element t = tag.duplicate();
//        Element VHt = publicKeyParameter.getG().powZn(lagrangePolynomial.evaluate(t)).getImmutable();
//        Element KPi2 = VHt.powZn(r1).getImmutable();
//        Element KPi3 = publicKeyParameter.getG().powZn(r1).getImmutable();
//        Element KPi4 = t.getImmutable();
//
//        res.put(String.valueOf(KPi.size()), new Pun2018PunctureKey(KPi1, KPi2, KPi3, KPi4));
//        return res;
//    }
//
//    public Element decrypt(Pairing pairing, Pun2018PublicKey publicKeyParameter, Pun2018CipherText cipherText, Pun2018UserKey userKey, Element[] d, Element tag,Element message) {
//        Element A = abeDecrypt(pairing, publicKeyParameter, cipherText, userKey);
//        Element B = punDecrypt(pairing, publicKeyParameter, cipherText, userKey, d, tag);
//        Element deMessage = cipherText.getC0().mul(B).div(A);
//        if (deMessage.isEqual(message)) {
//            System.err.println("decrypt yes:");
//        } else {
//            System.err.println("decrypt no:");
//        }
//        return deMessage;
//    }
//
//    /**
//     * �û�������Կ����
//     * @param pairing
//     * @param publicKeyParameter
//     * @param cipherText
//     * @param userKey
//     * @return
//     */
//    public Element abeDecrypt(Pairing pairing, Pun2018PublicKey publicKeyParameter, Pun2018CipherText cipherText, Pun2018UserKey userKey) {
//        Element sessionKey = null;
//        try {
//            Map<String, Element> omegaElementsMap = accessControlEngine.reconstructOmegas(pairing, userKey.getUserAttrs(), accessControlParameter);
//            Element A = pairing.getGT().newOneElement().getImmutable();
//            Element A1 = pairing.getGT().newOneElement().getImmutable();
//            Element A2 = pairing.getGT().newOneElement().getImmutable();
//            //��ĸ�Ҳ�������ʵ��
//            for (String attribute : omegaElementsMap.keySet()) {
//                Element lambad = omegaElementsMap.get(attribute).getImmutable();
//                Element D2 = userKey.getSk_D2s().get(attribute).getImmutable();
//                Element C1 = cipherText.getC1().getImmutable();
//                A2 = A2.mul(pairing.pairing(D2.powZn(lambad), C1));
//            }
//            Map<String,Integer> I = new HashMap<>();//�û����Զ�Ӧ��LSSS�е�����
//            for(int i=0;i< userKey.getUserAttrs().length;i++){
//                for(int j=0;j<rhos.length;j++){
//                    if(userKey.getUserAttrs()[i].equals(rhos[j])){
//                        I.put(rhos[j],j);
//                        break;
//                    }
//                }
//            }
//            //��ĸ������ʵ��
//            for (int j = 0; j < nMax; j++) {
//                Element D1 = userKey.getSk_D1s().get(String.valueOf(j)).getImmutable();
//                Element C2 = pairing.getG1().newOneElement().getImmutable();
//                for (String attribute : omegaElementsMap.keySet()) {
//                    String ij = I.get(attribute) +  String.valueOf(j);
//                    Element lambad = omegaElementsMap.get(attribute).getImmutable();
//                    Element C2temp = cipherText.getC2s().get(ij).getImmutable();//��Ҫ���Զ�Ӧ��LSSS�е�����
//                    C2 = C2.mul(C2temp.powZn(lambad)).getImmutable();
//                }
//                A1 = A1.mul(pairing.pairing(D1, C2)).getImmutable();
//            }
//            //����
//            A = pairing.pairing(userKey.getSk_D(), cipherText.getC1()).getImmutable();
//            //���ܽ��
//            sessionKey = A.div( A1.mul(A2) ).getImmutable();
//        } catch (UnsatisfiedAccessControlException e) {
//            System.out.println("Attributes associated with the ciphertext do not satisfy access policy associated with the secret key.");
//        }
//
//        //���Խ�����ȷ��
////        Element tt = publicKeyParameter.eggAlpha.powZn(s);
////        Element tt1 = pairing.pairing(publicKeyParameter.g, publicKeyParameter.g).powZn(beta.mul(ra).mul(s));
////        if (sessionKey.isEqual(tt1.mul(tt))) {
////            System.out.println("abe success 1");
////        } else {
////            System.out.println("abe fail 1");
////        }
//        return sessionKey;
//    }
//
//    /**
//     * ������Կ����
//     * @param pairing
//     * @param publicKeyParameter
//     * @param cipherText
//     * @param userKey
//     * @param d
//     * @param tag
//     * @return
//     */
//    public Element punDecrypt(Pairing pairing, Pun2018PublicKey publicKeyParameter, Pun2018CipherText cipherText, Pun2018UserKey userKey, Element[] d, Element tag) {
//        Element resultB = pairing.getGT().newOneElement().getImmutable();
//        Element[] dcopy = new Element[d.length + 1];
//        System.arraycopy(d, 0, dcopy, 1, d.length);
//        Map<String, Pun2018PunctureKey> punctureKey = userKey.getPunctureKey();
//        Pun2018PunctureKey KPi;
//        for (int i = 0; i < punctureKey.size(); i++) {
//            KPi = punctureKey.get(String.valueOf(i));
//            //denominator����
//            dcopy[0] = KPi.getKP04();
//            Element KPj1 = KPi.getKP01().getImmutable();
//            Element A = pairing.pairing(KPj1, cipherText.getC1()).getImmutable();
//            //numerator_left��ĸ�󲿷�
//            Element temp = pairing.getG1().newOneElement().getImmutable();
//            for (int k = 0; k < d.length; k++) {
//                Element coefficient = LagrangePolynomial.calCoef(pairing, dcopy, d[k]).getImmutable();
//                temp = temp.mul( cipherText.getC3s().get(String.valueOf(k)).powZn(coefficient) ).getImmutable();
//            }
//            Element KPj3 = KPi.getKP03().getImmutable();
//            Element B1 = pairing.pairing(KPj3, temp).getImmutable();
//            //numerator_right��ĸ�Ҳ���
//            Element KPj2 = KPi.getKP02().getImmutable();
//            Element omega_coeffi = LagrangePolynomial.calCoef(pairing, dcopy, dcopy[0]).getImmutable();
//            Element B2 = pairing.pairing(KPj2, cipherText.getC1()).powZn(omega_coeffi).getImmutable();
//
//            resultB = resultB.mul( A.div(B1.mul(B2)) ).getImmutable();
//        }
//        return resultB;
//    }

}