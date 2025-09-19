package fceds.tabs;

import basic.PairingUtils;
import fceds.tabs.automorphicSignature.AUT;
import fceds.tabs.automorphicSignature.AUTPublicParam;
import fceds.tabs.automorphicSignature.AUTPublicSecretKey;
import fceds.tabs.automorphicSignature.AUTSignature;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

public class TABS {
//    private Pairing curveParams;
    public Map<Element, String> idTable = new HashMap<>();
    public AUT aut;//自同构签名
    public TABSMasterKey tabsMasterKey;
    public TABSRevocationKey tabsRevocationKey;//追踪私钥
    public TABSPublicParam setup(Pairing pairing,Element g_,Element h_,Element s) {
        Element w = pairing.getG1().newRandomElement().getImmutable();//G1中元素
        Element g = h_;//G2中元素
        Element g1 = g.powZn(s).getImmutable();
        Element h = g_;//G1中元素
        Element h1 = h.powZn(s).getImmutable();
        String[] attr = {"1", "2", "3", "4", "5", "6", "7", "8", "9"};//全部属性
        //aut初始化
        aut = new AUT();
        AUTPublicParam autPublicParam =aut.setup(pairing);

        TABSPublicParam tabsPublicParam = new TABSPublicParam();
        tabsPublicParam.setG(g);
        tabsPublicParam.setW(w);
        tabsPublicParam.setH(h);
        tabsPublicParam.setH1(h1);
        tabsPublicParam.setG1(g1);
        tabsPublicParam.setAutPublicParam(autPublicParam);
        tabsPublicParam.setUniverseAttrs(attr);
        tabsMasterKey = new TABSMasterKey();
        tabsMasterKey.setS(s);
        tabsRevocationKey = new TABSRevocationKey();
        Element sita = pairing.getZr().newRandomElement().getImmutable();
        tabsRevocationKey.setSita(sita);
        return tabsPublicParam;

    }

    public TABSSecretKey keyGen(Pairing pairing, TABSPublicParam tabsPublicParam,String id,String[] userAttr) throws NoSuchAlgorithmException {
        AUTPublicSecretKey autPublicSecretKey = aut.keyGen(pairing,tabsPublicParam.getAutPublicParam());
        Element Kid = pairing.getG1().newRandomElement().getImmutable();
        Element ri;
        Map<String, Element> Ei = new HashMap<>();
        Map<String, Element> Gi = new HashMap<>();
        for (int i = 0; i < userAttr.length; i++) {
            Element tm = PairingUtils.MapByteArrayToGroup(pairing, userAttr[i].getBytes(), PairingUtils.PairingGroupType.G1);
//            Element tm = tabsPublicParam.G1.newElementFromBytes(userAttr[i].getBytes());
            ri = pairing.getZr().newRandomElement().getImmutable();
            Ei.put(userAttr[i], tm.powZn(tabsMasterKey.getS()).mul( Kid.powZn(ri) ).getImmutable());
            Gi.put(userAttr[i], tabsPublicParam.getG().powZn(ri).getImmutable() );
        }
        AUTSignature autSignature = aut.sign(pairing,tabsPublicParam.getAutPublicParam(),Kid,autPublicSecretKey.getAutSecretKey());
        TABSSecretKey tabsSecretKey = new TABSSecretKey(autPublicSecretKey,Kid,autSignature,Ei,Gi,userAttr);
        idTable.put(Kid,id);
        return tabsSecretKey;
    }

    public TABSSignature sign(Pairing pairing, TABSPublicParam tabsPublicParam,String message,
                              TABSSecretKey tabsSecretKey, Integer l, String[] policy)  {
        Element zi;
        Element z = pairing.getZr().newZeroElement().getImmutable();
        ArrayList<Element> Ci = new ArrayList<>();
        ArrayList<Element> PIi = new ArrayList<>();
        String[] Ap = getRandomIdList(policy,tabsSecretKey.getUserAttr(), l);
        Element fi;
        for (int i = 0; i < policy.length; i++) {
            if (isInSet(policy[i], Ap)) {
                fi = pairing.getZr().newOneElement().getImmutable();
            } else {
                fi = pairing.getZr().newZeroElement().getImmutable();
            }
            zi = pairing.getZr().newRandomElement().getImmutable();
            z = z.add(zi).getImmutable();
            Element tm = PairingUtils.MapByteArrayToGroup(pairing, policy[i].getBytes(), PairingUtils.PairingGroupType.G1);
            Element tm1 = tm.div(tabsPublicParam.getW()).getImmutable();
            Element tm2 = tabsPublicParam.getH().powZn(zi).getImmutable();
            Ci.add( tm1.powZn(fi).mul(tm2).getImmutable() );
            PIi.add( tm1.powZn(fi).mul( tm1.powZn(fi).div(tm1) ).mul(tm2).powZn(zi).getImmutable() );
        }

        Element sigma_1 = tabsPublicParam.getH1().powZn(z).getImmutable();
        Element sigma_3 = pairing.getG2().newOneElement().getImmutable();
        for (int i = 0; i < Ap.length; i++) {
            sigma_1 = sigma_1.mul( tabsSecretKey.getSkEi().get(Ap[i]) ).getImmutable();
            sigma_3 = sigma_3.mul( tabsSecretKey.getSkGi().get(Ap[i]) ).getImmutable();
        }
        Element t = pairing.getZr().newRandomElement().getImmutable();
        Element Hm = PairingUtils.MapByteArrayToGroup(pairing, message.getBytes(), PairingUtils.PairingGroupType.G1);
        sigma_1 = sigma_1.mul( Hm.powZn(t) ).getImmutable();
        //实现不可链接性
        Element rp = pairing.getZr().newRandomElement().getImmutable();
        sigma_3 = sigma_3.mul( tabsPublicParam.getG().powZn(rp) ).getImmutable();
        sigma_1 = sigma_1.mul( tabsSecretKey.getKid().powZn(rp) ).getImmutable();

//        Element Hm = tabsPublicParam.G1.newElementFromBytes(message.getBytes());//hash消息
        TABSSignature tbsSignature = new TABSSignature();
        tbsSignature.setSigma_1(sigma_1);
        Element sigma_2 = tabsPublicParam.getG().powZn(t).getImmutable();
        tbsSignature.setSigma_2(sigma_2);
        tbsSignature.setSigma_3(sigma_3);
        tbsSignature.setCi(Ci);
        tbsSignature.setPIi(PIi);
        tbsSignature.setKid(tabsSecretKey.getKid());
        tbsSignature.setSigma_Kid(tabsSecretKey.getAutSignature());
        return tbsSignature;
    }

    public Boolean isInSet(String oneAttr, String[] attrs) {
        boolean result = false;
        for (int i = 0; i < attrs.length; i++) {
            if (oneAttr.equals(attrs[i])) {
                result = true;
                break;
            }
        }
        return result;
    }

    public String[] getRandomIdList(String[] policy,String[] userAttr, int count) {//策略和用户属性交集中的l个元素
        Set<String> policySet = new HashSet<>();
        Collections.addAll(policySet, policy);
        Set<String> userAttrSet = new HashSet<>();
        Collections.addAll(userAttrSet, userAttr);
        policySet.retainAll(userAttrSet);
        String[] randomIdList = new String[count];
        int i=0;
        if(policySet.size()>=count){
            for(String attr:policySet){
                randomIdList[i++] = attr;
                if(i>=count){
                    break;
                }
            }
        }
        return randomIdList;
    }

    public Boolean verify(Pairing pairing,TABSPublicParam tabsPublicParam,TABSSignature tbsSignature, String message, Integer l, String[] policy, TABSSecretKey tabsSecretKey) {
        Element e_sigma1_g =pairing.pairing( tbsSignature.getSigma_1(),tabsPublicParam.getG() ).getImmutable();
        Element Hm = PairingUtils.MapByteArrayToGroup(pairing, message.getBytes(), PairingUtils.PairingGroupType.G1);
//        Element Hm = tabsPublicParam.G1.newElementFromBytes(message.getBytes());
//        Element tempσ3 = G2.newElementFromBytes(tbsSignature.σ3.toBytes());
        Element e_K_sigma3 = pairing.pairing( tbsSignature.getKid(), tbsSignature.getSigma_3() ).getImmutable();
//        Element tempσ2 = G2.newElementFromBytes(tbsSignature.σ2.toBytes());
        Element e_Hm_sigma2 = pairing.pairing( Hm, tbsSignature.getSigma_2() ).getImmutable();
        Element sumCi = pairing.getG1().newOneElement().getImmutable();
        Boolean res1 = true;
        Element e_h_PIi,e_Ci;
        for(int i=0;i<policy.length; i++){
            if(res1){
                Element tm = PairingUtils.MapByteArrayToGroup(pairing, policy[i].getBytes(), PairingUtils.PairingGroupType.G1);
//                Element tm = tabsPublicParam.G1.newElementFromBytes(policy[i].getBytes());
                Element tm1 = tm.div( tabsPublicParam.getW()).getImmutable();
//                Element tempπi = G2.newElementFromBytes(tbsSignature.πi.get(i).toBytes());
                e_h_PIi = pairing.pairing(tabsPublicParam.getH(),pairing.getG2().newElementFromBytes( tbsSignature.getPIi().get(i).toBytes() ) ).getImmutable();
//                Element tempCi = G2.newElementFromBytes(tbsSignature.Ci.get(i).duplicate().mul(tm1.invert()).toBytes());
                e_Ci = pairing.pairing(tbsSignature.getCi().get(i),pairing.getG2().newElementFromBytes( tbsSignature.getCi().get(i).div(tm1).toBytes() ) ).getImmutable();
                if(!e_Ci.isEqual(e_h_PIi)){
                    res1 = false;
                }
            }
            sumCi = sumCi.mul( tbsSignature.getCi().get(i) ).getImmutable();
        }
        sumCi = sumCi.mul( tabsPublicParam.getW().powZn(pairing.getZr().newElement(l)) ).getImmutable();
//        Element tempg1 = G2.newElementFromBytes(tabsPublicParam.g1.toBytes());
        Element sumCi_g1 = pairing.pairing( sumCi,tabsPublicParam.getG1() ).getImmutable();
        Boolean res2 = e_sigma1_g.isEqual( sumCi_g1.mul(e_Hm_sigma2.mul(e_K_sigma3)) );
        Boolean res3 = aut.verify(pairing,tabsPublicParam.getAutPublicParam(),
                tabsSecretKey.getKid(),tbsSignature.getSigma_Kid(),
                tabsSecretKey.getAutPublicSecretKey().getAutPublicKey());//自同构签名验证
        if(!res1){
            System.out.println("TABS verify 1 fail");
            return res1;
        }else if(!res2){
            System.out.println("TABS verify 2 fail");
            return res2;
        }else if(!res3){
            System.out.println("TABS verify 3 fail");
            return res3;
        }else{
//            System.out.println("TABS verify success");
            return true;
        }
    }
    public String trace(TABSSignature tbsSignature, TABSRevocationKey tabsRevocationKey, TABSPublicParam tabsPublicParam, Map<Element,String> idTable){
        return idTable.get(tbsSignature.getSigma_Kid());
    }
    private static void elementFromString(Element h, String s)
            throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        byte[] digest = md.digest(s.getBytes());
        h.setFromHash(digest, 0, digest.length);
    }
}
