package mytest.sp_absc.PABS;

import basic.PairParameterUtils;
import basic.PairingUtils;
import com.alibaba.fastjson.JSONObject;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import mytest.pun31.BloomFilter;
import fceds.CPABE.MSP;

import java.util.BitSet;
import java.util.List;

/**
 * this construction is based on (2017_Gu) Efficient and secure attribute-based signature for monotone predicates
 */
public class PABS {
    Pairing pairing;
    Element msk;
    int tmax;
    BloomFilter bloomFilter;
    //used for test
//    Element T0test;

    public PABSPublicParam setup(Pairing pairing, int tmax, int n, int k) {
        this.pairing = pairing;
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        Element a = pairing.getZr().newRandomElement().getImmutable();
        Element[] vj = new Element[tmax];
        Element[] Vj = new Element[tmax];
        for (int i = 0; i < tmax; i++) {
            vj[i] = pairing.getZr().newRandomElement().getImmutable();
            Vj[i] = g.powZn(vj[i]).getImmutable();
        }
        Element v0 = pairing.getZr().newRandomElement().getImmutable();
        Element V0 = g.powZn(v0).getImmutable();
        bloomFilter = BloomFilter.getInstance(n, k);
        Element A = h.powZn(a).getImmutable();
        Element mu = pairing.getG1().newRandomElement().getImmutable();
        this.msk = a;
        this.tmax = tmax;
        PABSPublicParam pabsPublicParam = new PABSPublicParam(n, g, h, A, V0, Vj, mu);
        return pabsPublicParam;
    }

    public PABSAtrrKey keyGen(PABSPublicParam pabsPublicParam, String[] attrStr,Element[] S) {
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element[][] U = new Element[S.length][tmax];
        Element gama = pairing.getZr().newOneElement().getImmutable();
        for (int i = 0; i < S.length; i++) {
            for (int j = 0; j < tmax; j++) {
                U[i][j] = pabsPublicParam.getV()[j].powZn(S[i].mulZn(r)).getImmutable();
            }
            gama = gama.mul(S[i]).getImmutable();
        }
        Element[] Ki = new Element[pabsPublicParam.getN()];
        for (int i = 0; i < Ki.length; i++) {
            Element Hi = PairingUtils.MapByteArrayToGroup(pairing, String.valueOf(i).getBytes(), PairingUtils.PairingGroupType.Zr);
            Ki[i] = pabsPublicParam.getG().powZn( r.div(msk.add(Hi)) ).getImmutable();
        }
        Element Hgamma = PairingUtils.MapByteArrayToGroup(pairing, gama.toBytes(), PairingUtils.PairingGroupType.Zr);
        Element X0 = ( pabsPublicParam.getG().powZn(msk) ).mul( pabsPublicParam.getV0().powZn(r.mul(Hgamma)) ).getImmutable();
        Element X1 = pabsPublicParam.getH().powZn(r).getImmutable();
        BitSet T = new BitSet(bloomFilter.getDEFAULT_SIZE());
        PABSAtrrKey pabsAtrrKey = new PABSAtrrKey(X0, X1, U, Ki, T, S, attrStr);
        return pabsAtrrKey;
    }

    public PABSAtrrKey puncture(PABSPublicParam pabsPublicParam, PABSAtrrKey pabsAtrrKey, String message) {
        PABSAtrrKey res = pabsAtrrKey;
        List<Integer> index = bloomFilter.update(res.getB(), message);
        Element[] Ki = res.getKi();
        for (int i = 0; i < index.size(); i++) {
            Ki[index.get(i)] = null;
        }
        res.setKi(Ki);
        return res;
    }

    public PABSSignature sign(PABSPublicParam pabsPublicParam, PABSAtrrKey pabsAtrrKey, String message, String policy) throws Exception {
        List<Integer> res = bloomFilter.check(pabsAtrrKey.getB(), message);
        if (res.size() == 0) {
            System.out.println("======the message has been punctured======");
            return null;
        }
        int small = res.get(0);
        for (int i = 1; i < res.size(); i++) {
            if (res.get(i) < small) {
                small = res.get(i);
            }
        }
        Element epsilon = pairing.getZr().newRandomElement().getImmutable();
        Element T0 = pairing.pairing(pabsPublicParam.getG(), pabsAtrrKey.getX1()).powZn(epsilon).getImmutable();
//        T0test = T0;
        JSONObject Msg = new JSONObject();
        Msg.put("message", message);
        Msg.put("policy", policy);
        Msg.put("T0", T0.toBytes());
        String Msg1 = Msg.toString();
        Element k = PairingUtils.MapByteArrayToGroup(pairing, Msg1.getBytes(), PairingUtils.PairingGroupType.Zr);
        Element T1 = pabsAtrrKey.getKi()[small].powZn( epsilon.sub(k) ).getImmutable();
        Element T2 = pairing.pairing( pabsPublicParam.getG(), pabsAtrrKey.getX1() ).powZn(k).getImmutable();
        Element gamma = pairing.getZr().newOneElement().getImmutable();
        for (int i = 0; i < pabsAtrrKey.getAttr().length; i++) {
            gamma = gamma.mul(pabsAtrrKey.getAttr()[i]).getImmutable();
        }
        Element Hgamma = PairingUtils.MapByteArrayToGroup(pairing, gamma.toBytes(), PairingUtils.PairingGroupType.Zr);
        Element r0 = pairing.getZr().newRandomElement().getImmutable();
        Element r1 = pairing.getZr().newRandomElement().getImmutable();
        Element Y0 = pabsAtrrKey.getX0().mul( pabsPublicParam.getV0().powZn(r0.mul(Hgamma)) ).mul( pabsPublicParam.getMu().powZn(r1.mul(k)) ).getImmutable();
        Element Y1 = pabsAtrrKey.getX1().mul(pabsPublicParam.getH().powZn(r0)).getImmutable();
        Element Y2 = pabsPublicParam.getH().powZn(r1).getImmutable();

        Element[][] msp = MSP.createMSP(policy, tmax, pairing);
        Element[] Wi = new Element[pabsAtrrKey.getAttrStr().length];
        Element one = pairing.getZr().newOneElement().getImmutable();
        for (int i = 0; i < msp.length; i++) {
            Wi[i] = Y1.powZn( one.div(pabsAtrrKey.getAttr()[i]) ).getImmutable();
        }
        Element[] Zj = new Element[tmax];
        for (int j = 0; j < msp[0].length; j++) {
            Element tempU = pairing.getG1().newOneElement().getImmutable();
            Element tempV = pairing.getG1().newOneElement().getImmutable();
            for (int i = 0; i < msp.length; i++) {
                tempU = tempU.mul( pabsAtrrKey.getX2()[i][j].powZn(msp[i][j]) ).getImmutable();
                tempV = tempV.mul( pabsPublicParam.getV()[j].powZn( pabsAtrrKey.getAttr()[i].mul(msp[i][j]).mul(r0) ) ).getImmutable();
            }
            Zj[j] = Y0.mul(tempU).mul(tempV).getImmutable();
        }
        PABSSignature pabsSignature = new PABSSignature(policy, small, T1, T2, Y1, Y2, Wi, Zj,pabsAtrrKey.getAttr());
        return pabsSignature;
    }

    public Boolean verify(PABSPublicParam pabsPublicParam, String policy, PABSSignature pabsSignature, String message) {
        Element Hphi = PairingUtils.MapByteArrayToGroup(pairing, String.valueOf(pabsSignature.getPhi()).getBytes(), PairingUtils.PairingGroupType.Zr);
        Element e_T1_A = pairing.pairing(pabsSignature.getT1(), pabsPublicParam.getA().mul(pabsPublicParam.getH().powZn(Hphi))).getImmutable();
        Element T0 = e_T1_A.mul(pabsSignature.getT2()).getImmutable();
//        if(T0test.isEqual(T0)){
//            System.out.println("T0 ok");
//        }
        JSONObject Msg = new JSONObject();
        Msg.put("message", message);
        Msg.put("policy", policy);
        Msg.put("T0", T0.toBytes());
        String Msg1 = Msg.toString();
        Element k = PairingUtils.MapByteArrayToGroup(pairing, Msg1.getBytes(), PairingUtils.PairingGroupType.Zr);
        Element e_u_Y2 = pairing.pairing(pabsPublicParam.getMu().powZn(k), pabsSignature.getY2()).getImmutable();
        Element gamma = pairing.getZr().newOneElement().getImmutable();
        for (int i = 0; i < pabsSignature.getAttr().length; i++) {
            gamma = gamma.mul(pabsSignature.getAttr()[i]).getImmutable();
        }
        Element Hgamma = PairingUtils.MapByteArrayToGroup(pairing, gamma.toBytes(), PairingUtils.PairingGroupType.Zr);
        Element e_V0_Y1 = pairing.pairing(pabsPublicParam.getV0(), pabsSignature.getY1().powZn(Hgamma)).getImmutable();
        Element e_g_A = pairing.pairing(pabsPublicParam.getG(), pabsPublicParam.getA()).getImmutable();
        Element[][] msp = MSP.createMSP(policy, tmax, pairing);
        Element temp = e_u_Y2.mul(e_V0_Y1).getImmutable();
        Boolean res = true;
        for (int j = 0; j < msp[0].length; j++) {
            Element e_Zj_h = pairing.pairing(pabsSignature.getZj()[j], pabsPublicParam.getH()).getImmutable();
            Element e_Vj_Y1Wi = pairing.getGT().newOneElement().getImmutable();
            Element tmp =  pairing.getGT().newOneElement().getImmutable();
            for (int i = 0; i < msp.length; i++) {
                e_Vj_Y1Wi = e_Vj_Y1Wi.mul( pairing.pairing(pabsPublicParam.getV()[j].powZn(msp[i][j]),
                        pabsSignature.getY1().mul(pabsSignature.getWi()[i]).powZn(pabsSignature.getAttr()[i])) ).getImmutable();
                tmp = tmp.mul( pairing.pairing(pabsPublicParam.getV()[j].powZn(msp[i][j]),pabsSignature.getWi()[i].powZn( pabsSignature.getAttr()[i] )) ).getImmutable();
            }
            Element left = e_Zj_h.div(temp.mul(e_Vj_Y1Wi)).getImmutable();
            Element right = e_g_A.duplicate().getImmutable();
            if (j == 0) {
                right = right.div(pairing.pairing(pabsPublicParam.getV()[j], pabsSignature.getY1())).getImmutable();
            }
            if (!left.isEqual(right)) {
                System.out.println("======pabs fail : "+j);
                res = false;
                break;
            }
        }
        return res;
    }
    public static void main(String[] args){
        PABS pabs = new PABS();
        Pairing pairing = PairParameterUtils.getPairingFromString("d_param");
//        Element zr =  pairing.getZr().newElement(-1).getImmutable();
//        Element zr1 =  pairing.getZr().newElement(1).getImmutable();
//        Element zr2 = zr.add(zr1).getImmutable();

//        Element zr = pairing.getZr().newZeroElement().getImmutable();
//        Element g = pairing.getG1().newRandomElement().getImmutable();
//        Element h = pairing.getG2().newRandomElement().getImmutable();
//        Element e_gh = pairing.pairing(g.powZn(zr),h).getImmutable();
        int tmax = 50;
        int n = 50;
        int k =10;
        PABSPublicParam pabsPublicParam = pabs.setup(pairing,tmax,n,k);
        Element msk = pabs.msk;
        int attrNum = 3;
        String[] attrStr = new String[attrNum];
        Element[] S= new Element[attrNum];
        for(int i=1;i<=attrNum;i++){
            attrStr[i-1] = String.valueOf(i);
            S[i-1] = pairing.getZr().newElement(i).getImmutable();
//            S[i-1] = pairing.getZr().newRandomElement().getImmutable();//More time-consuming
        }
        long begin = System.currentTimeMillis();
        PABSAtrrKey atrrKey = pabs.keyGen(pabsPublicParam,attrStr,S);
        long end = System.currentTimeMillis();
        System.out.println("keyGen time : "+(end - begin));
        String policy = "1 and 2 and 3";
        String message = "hello";
        try {
            PABSAtrrKey punctureKey = pabs.puncture(pabsPublicParam,atrrKey,message+"11");
            begin = System.currentTimeMillis();
            PABSSignature pabsSignature = pabs.sign(pabsPublicParam,atrrKey,message,policy);
            end = System.currentTimeMillis();
            System.out.println("sign time : "+(end - begin));
            begin = System.currentTimeMillis();
            Boolean res = pabs.verify(pabsPublicParam,policy,pabsSignature,message);
            end = System.currentTimeMillis();
            System.out.println("verify time : "+(end - begin));
            if(res){
                System.out.println("======PABS verify success======");
            }else {
                System.out.println("======PABS verify fail======");
            }
        }catch (Exception e){
            e.printStackTrace();
        }
    }
}

