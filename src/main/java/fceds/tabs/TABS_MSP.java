package fceds.tabs;

import basic.PairParameterUtils;
import basic.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.jpbc.PairingParameters;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import it.unisa.dia.gas.plaf.jpbc.util.ElementUtils;
import fceds.CPABE.MSP;
import fceds.tabs.SubGD.*;
import fceds.tabs.SubGD.Vector;
import fceds.tabs.automorphicSignature.*;

import java.security.NoSuchAlgorithmException;
import java.util.*;

//used for tabs msp in a symmetric bilinear of composite order
public class TABS_MSP {
    public Map<Element, String> idTable = new HashMap<>();
    public AUT aut;//自同构签名
    public TABSMasterKey tabsMasterKey;
    public TABSRevocationKey tabsRevocationKey;//追踪私钥
    AUTPublicSecretKey autPublicSecretKey;

    PairingParameters typeA1Params;
    NIZK nizk;
    Pairing pairing;

    public TABSPublicParam setup(PairingParameters typeA1Params) {
        this.typeA1Params = typeA1Params;
        pairing = PairingFactory.getPairing(typeA1Params);
        Element w = pairing.getG1().newRandomElement().getImmutable();//G1中元素
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element s = pairing.getZr().newRandomElement().getImmutable();
        Element g1 = g.powZn(s).getImmutable();
        Element h = ElementUtils.getGenerator(pairing, g, typeA1Params, 0, 2).getImmutable();
        ;//G1中元素
        Element h1 = h.powZn(s).getImmutable();
        String[] attr = {"1", "2", "3", "4", "5", "6", "7", "8", "9"};//the universe of attributes
        //aut初始化
        aut = new AUT();
        AUTPublicParam autPublicParam = aut.setup(pairing);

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

    public TABSSecretKey keyGen(TABSPublicParam tabsPublicParam, String id, String[] userAttr) throws NoSuchAlgorithmException {
        autPublicSecretKey = aut.keyGen(pairing, tabsPublicParam.getAutPublicParam());
        Element Kid = pairing.getG1().newRandomElement().getImmutable();
        Element ri;
        Map<String, Element> Ei = new HashMap<>();
        Map<String, Element> Gi = new HashMap<>();
        for (int i = 0; i < userAttr.length; i++) {
            Element tm = PairingUtils.MapByteArrayToGroup(pairing, userAttr[i].getBytes(), PairingUtils.PairingGroupType.G1);
            ri = pairing.getZr().newRandomElement().getImmutable();
            Ei.put(userAttr[i], tm.powZn(tabsMasterKey.getS()).mul(Kid.powZn(ri)).getImmutable());
            Gi.put(userAttr[i], tabsPublicParam.getG().powZn(ri).getImmutable());
        }
        AUTSignature autSignature = aut.sign(pairing, tabsPublicParam.getAutPublicParam(), Kid, autPublicSecretKey.getAutSecretKey());
        TABSSecretKey tabsSecretKey = new TABSSecretKey(autPublicSecretKey, Kid, autSignature, Ei, Gi, userAttr);
        idTable.put(Kid, id);
        return tabsSecretKey;
    }

    public TABSSignature sign(TABSPublicParam tabsPublicParam, byte[] message,
                              TABSSecretKey tabsSecretKey, Integer l, String[] policy) {
        Element zi;
        Element z = pairing.getZr().newZeroElement().getImmutable();
        ArrayList<Element> Ci = new ArrayList<>();
        ArrayList<Element> PIi = new ArrayList<>();
//        String[] Ap = getRandomIdList(policy,tabsSecretKey.getUserAttr(), l);
        String[] Ap = policy;
        Element[] fi = new Element[Ap.length];
        Element tmpfi = pairing.getZr().newOneElement().getImmutable();
        //for nizk
        Element[] lamda = new Element[policy.length];
        Element[] lamdaP = new Element[policy.length];
        Element[] mu = new Element[policy.length];
        Element sumCi = pairing.getG1().newOneElement().getImmutable();
        for (int i = 0; i < policy.length; i++) {
            fi[i] = tmpfi;
            zi = pairing.getZr().newRandomElement().getImmutable();
            z = z.add(zi).getImmutable();
            Element tm = PairingUtils.MapByteArrayToGroup(pairing, policy[i].getBytes(), PairingUtils.PairingGroupType.G1);
            Element tm1 = tm.div(tabsPublicParam.getW()).getImmutable();
            Element tm2 = tabsPublicParam.getH().powZn(zi).getImmutable();
            Element tmpci = tm1.powZn(tmpfi).mul(tm2).getImmutable();
            Ci.add(tmpci);
            PIi.add( tmpci.powZn(zi).getImmutable());
            //for nizk
            lamda[i] = tmpfi;
            lamdaP[i] = tmpfi;
            mu[i] = tmpfi;
            sumCi = sumCi.mul(tmpci).getImmutable();
        }
        Element sigma_1 = tabsPublicParam.getH1().powZn(z).getImmutable();
        Element sigma_3 = pairing.getG2().newOneElement().getImmutable();
        for (int i = 0; i < Ap.length; i++) {
            sigma_1 = sigma_1.mul(tabsSecretKey.getSkEi().get(Ap[i])).getImmutable();
            sigma_3 = sigma_3.mul(tabsSecretKey.getSkGi().get(Ap[i])).getImmutable();
        }
        Element t = pairing.getZr().newRandomElement().getImmutable();
        Element Hm = PairingUtils.MapByteArrayToGroup(pairing, message, PairingUtils.PairingGroupType.G1).getImmutable();
        sigma_1 = sigma_1.mul(Hm.powZn(t)).getImmutable();
        //to achieve unlinkability
        Element rp = pairing.getZr().newRandomElement().getImmutable();
        sigma_3 = sigma_3.mul(tabsPublicParam.getG().powZn(rp)).getImmutable();
        sigma_1 = sigma_1.mul(tabsSecretKey.getKid().powZn(rp)).getImmutable();
        Element sigma_2 = tabsPublicParam.getG().powZn(t).getImmutable();

        long begin = System.currentTimeMillis();
        //nizk
        nizk = new NIZK(pairing);
//        //nizk for aut
        Element Kid = tabsSecretKey.getKid().getImmutable();
        Element e_sigma1_g = pairing.pairing(sigma_1, tabsPublicParam.getG()).getImmutable();
//        Element e_K_sigma3 = pairing.pairing(Kid, sigma_3).getImmutable();
        Element e_Hm_sigma2 = pairing.pairing(Hm, sigma_2).getImmutable();
        Element e_ci_g = pairing.pairing(sumCi.mul(tabsPublicParam.getW().powZn(pairing.getZr().newElement(policy.length))), tabsPublicParam.getG1()).getImmutable();
        Element t0 = e_sigma1_g.mul(e_Hm_sigma2.invert()).mul(e_ci_g.invert());
        AUTSignature autSignature = tabsSecretKey.getAutSignature();
        AUTPublicParam autPublicParam = tabsPublicParam.getAutPublicParam();
        AUTPublicKey autPublicKey = autPublicSecretKey.getAutPublicKey();
        Element autM = aut.changeMessageDH(pairing, autPublicParam, Kid).getM().getImmutable();
        Element[] y = new Element[]{Kid, autSignature.getA(), autSignature.getC(), autSignature.getD(), autSignature.getR(), autSignature.getS(), autM};

        Matrix S = Matrix.random(pairing.getZr(), y.length, 1);
        Vector s = S.getColumn(0);
        Element[] D = new Element[y.length];
        for (int i = 0; i < y.length; i++) {
            D[i] = y[i].add(nizk.getU().mulZn(s.get(i))).getImmutable();
        }
        Element t1 = pairing.getGT().newOneElement().getImmutable();
        Element e_K_H = pairing.pairing(autPublicParam.getK(), autPublicParam.getH()).getImmutable();
        List<NIZK_Statement> statements_PPE = new ArrayList<>();
        statements_PPE.add(new NIZK_Statement(new Element[]{sigma_3}, new Element[]{s.get(0)},
                new Element[]{y[0]}, null, t0, new Element[]{D[0]}));//TABS the second verify equation (sigma3,Kid) =
        statements_PPE.add(new NIZK_Statement(new Element[]{autPublicParam.getH(), autPublicParam.getF().invert().getImmutable()}, new Element[]{s.get(2), s.get(3)},
                new Element[]{y[2], y[3]}, null, t1, new Element[]{D[2], D[3]}));//(c,h)=(f,d)----->(c,h)(f^-1,d) = 1
        statements_PPE.add(new NIZK_Statement(new Element[]{autPublicParam.getH(), autPublicParam.getG().invert().getImmutable()},
                new Element[]{s.get(4), s.get(5)}, new Element[]{y[4], y[5]}, null, t1, new Element[]{D[4], D[5]}));//(r,h)=(g,s)----->(r,h)(g^-1,s) = 1
        //(A,YD)=(KM,H)(T,S)----->(M,H^-1)(A,Y)(S,T^-1)(A,D) = (K,H)
        statements_PPE.add(new NIZK_Statement(new Element[]{autPublicParam.getH().invert().getImmutable(), autPublicKey.getHx(), autPublicParam.getT().invert().getImmutable()},
                new Element[]{s.get(6), s.get(1), s.get(5)}, new Element[]{y[6], y[1], y[5]},
                pairing.getZr().newOneElement().getImmutable(), e_K_H, new Element[]{D[6], D[1], D[5], D[3]}));

        List<NIZK_Proof> proofs_PPE = new ArrayList<>();
        for (int i = 0; i < statements_PPE.size() - 1; i++) {
            NIZK_Proof proof = nizk.generateProof_PPE(pairing, statements_PPE.get(i).getA(), statements_PPE.get(i).getS());
            proof.setD(statements_PPE.get(i).getD());
            proofs_PPE.add(proof);//part of D
        }
        NIZK_Proof proofTMP = nizk.generateProof_PPE(pairing, statements_PPE.get(3).getA(), statements_PPE.get(3).getS(),
                statements_PPE.get(3).getGamma(), new Element[]{y[1], y[3]}, new Element[]{s.get(1), s.get(3)});//part of D
        proofTMP.setD(statements_PPE.get(3).getD());
        proofs_PPE.add(proofTMP);
//        for (int i = 0; i < proofs_PPE.size(); i++) {
//            boolean res = nizk.verify_PPE(pairing, statements_PPE.get(i), proofs_PPE.get(i));
//            if (res) {
//                System.out.println(i + " PPE verify ok");
//            } else {
//                System.out.println(i + " PPE verify fail");
//            }
//        }
        //nizk for msp
        Element[][] mspMatrix = MSP.creatMSP(policy.length, pairing);
        Matrix R_lamda = Matrix.random(pairing.getZr(), policy.length, 1);
        Matrix R_lamdaP = Matrix.random(pairing.getZr(), policy.length, 1);
        Matrix R_f = Matrix.random(pairing.getZr(), policy.length, 1);
        Matrix R_u = Matrix.random(pairing.getZr(), policy.length, 1);

        Element[] X_lamda = new Element[policy.length];
        Element[] X_lamdaP = new Element[policy.length];
        Element[] X_f = new Element[policy.length];
        Element[] X_u = new Element[policy.length];

        Element[] C_lamda = new Element[policy.length];
        Element[] C_lamdaP = new Element[policy.length];
        Element[] C_f = new Element[policy.length];
        Element[] C_u = new Element[policy.length];
        Element[] b = new Element[]{pairing.getZr().newOneElement().getImmutable()};
        Element[] b1 = new Element[]{pairing.getZr().newElement(-1).getImmutable()};
        Matrix gamma = new Matrix(new Element[][]{{pairing.getZr().newOneElement().getImmutable()}});
        for (int i = 0; i < policy.length; i++) {
            X_lamda[i] = pairing.getZr().newOneElement().getImmutable();
            X_lamdaP[i] = X_lamda[i];
            X_f[i] = X_lamdaP[i];
            X_u[i] = X_lamdaP[i];
            C_lamda[i] = nizk.getP().mulZn(X_lamda[i]).add(nizk.getU().mulZn(R_lamda.get(i, 0))).getImmutable();
            C_lamdaP[i] = nizk.getP().mulZn(X_lamdaP[i]).add(nizk.getU().mulZn(R_lamdaP.get(i, 0))).getImmutable();
            C_f[i] = nizk.getP().mulZn(X_f[i]).add(nizk.getU().mulZn(R_f.get(i, 0))).getImmutable();
            C_u[i] = nizk.getP().mulZn(X_u[i]).add(nizk.getU().mulZn(R_u.get(i, 0))).getImmutable();
        }

        Vector x_lamda = new Vector(X_lamda);
        Vector c_lamda = new Vector(C_lamda);
        Matrix M = new Matrix(mspMatrix);
        List<Statement> statements_QE = new ArrayList<>();// statement for lamda
        List<SingleProof_subGD> proofs_QE = new ArrayList<>();
        Statement tmp1 = new Statement(null, new Vector(M.getColumn(0)), null, tmpfi);
        statements_QE.add( tmp1 );
        proofs_QE.add(nizk.generateProof_QE(pairing, tmp1, x_lamda, R_lamda, c_lamda));
        Element zero = pairing.getZr().newZeroElement().getImmutable();
        Element one = pairing.getZr().newOneElement().getImmutable();
        //for lamda
        for (int i = 1; i < policy.length; i++) {
            Statement tmp = new Statement(null, new Vector(M.getColumn(i)), null, zero);
            statements_QE.add(tmp);
            proofs_QE.add(nizk.generateProof_QE(pairing, tmp, x_lamda, R_lamda, c_lamda));
        }
        //for fi
        for (int i = 0; i < policy.length; i++) {
            Statement tmp = new Statement(null, new Vector(b), null, one);
            statements_QE.add(tmp);
            proofs_QE.add( nizk.generateProof_QE_f(pairing, tmp,X_f[i],R_f.get(i,0),new Vector(new Element[]{C_f[i]}) ));
        }
//        for (int i = 0; i < proofs_QE.size(); i++) {
//            boolean res = nizk.verify_QE(pairing, statements_QE.get(i), proofs_QE.get(i));
//            if (res) {
//                System.out.println(i + " QE verify ok");
//            } else {
//                System.out.println(i + " QE verify fail");
//            }
//        }

        // for lamdaP
        List<Statement> statements_QE_1 = new ArrayList<>();// statement for lamda
        List<SingleProof_subGD> proofs_QE_1 = new ArrayList<>();
        for(int i=0;i<policy.length;i++){
            Statement tmp =new Statement(null,new Vector(b1),gamma,zero);
            statements_QE_1.add( tmp );
            proofs_QE_1.add( nizk.generateProof_QE_u(pairing,tmp,new Element[]{X_lamdaP[i],X_f[i]},
                    new Element[]{R_lamdaP.get(i,0),R_f.get(i,0)}  ,new Vector(new Element[]{C_lamdaP[i],C_f[i]}) )  );
        }
        //for u
        for(int i=0;i<policy.length;i++){
            Statement tmp =  new Statement(null,null,gamma,one);
            statements_QE_1.add( tmp );
            proofs_QE_1.add( nizk.generateProof_QE_u( pairing,tmp,new Element[]{X_u[i],X_lamdaP[i]},
                    new Element[]{R_u.get(i,0),R_lamdaP.get(i,0)},new Vector( new Element[]{C_u[i],C_lamdaP[i]}) ) );

        }
//        for (int i = 0; i < proofs_QE_1.size(); i++) {
//            boolean res = nizk.verify_QE_u(pairing, statements_QE_1.get(i), proofs_QE_1.get(i));
//            if (res) {
//                System.out.println(i + " QE_1 verify ok");
//            } else {
//                System.out.println(i + " QE_1 verify fail");
//            }
//        }
        long end = System.currentTimeMillis();
        System.out.println("nizk time : "+(end-begin));
        Element[][] Ctmp = new Element[][]{C_lamda,C_lamdaP,C_f,C_u};
        NIZK_Temp nizk_temp = new NIZK_Temp(Ctmp,statements_PPE,proofs_PPE,statements_QE,proofs_QE, statements_QE_1,proofs_QE_1);

//        Element Hm = tabsPublicParam.G1.newElementFromBytes(message.getBytes());//hash消息
        TABSSignature tbsSignature = new TABSSignature();
        tbsSignature.setSigma_1(sigma_1);
        tbsSignature.setSigma_2(sigma_2);
        tbsSignature.setSigma_3(sigma_3);
        tbsSignature.setCi(Ci);
        tbsSignature.setPIi(PIi);
        tbsSignature.setKid(tabsSecretKey.getKid());
        tbsSignature.setSigma_Kid(tabsSecretKey.getAutSignature());
        tbsSignature.setNizk_temp(nizk_temp);
        return tbsSignature;
    }

    public Boolean verify_nizk(NIZK_Temp nizk_temp){
        Boolean res =true;
        for (int i = 0; i < nizk_temp.getProofs_PPE().size(); i++) {
            res = nizk.verify_PPE(pairing, nizk_temp.getStatements_PPE().get(i), nizk_temp.getProofs_PPE().get(i));
            if (!res) {
                System.out.println(i + " PPE verify fail");
                return  false;
            }
        }
        for (int i = 0; i < nizk_temp.getProofs_QE().size(); i++) {
            res = nizk.verify_QE(pairing, nizk_temp.getStatements_QE().get(i), nizk_temp.getProofs_QE().get(i));
            if (!res) {
                System.out.println(i + " QE verify fail");
                return  false;
            }
        }
        for (int i = 0; i < nizk_temp.getProofs_QE_1().size(); i++) {
            res = nizk.verify_QE_u(pairing, nizk_temp.getStatements_QE_1().get(i), nizk_temp.getProofs_QE_1().get(i));
            if (!res) {
                System.out.println(i + " QE_1 verify fail");
                return  false;
            }
        }
        return res;
    }

    public Boolean verify(TABSPublicParam tabsPublicParam, TABSSignature tbsSignature, String message, Integer l, String[] policy, TABSSecretKey tabsSecretKey) {
        Boolean res1 = true;
        Element e_h_PIi,e_Ci;
        for(int i=0;i<policy.length; i++){
            if(res1){
                Element tm = PairingUtils.MapByteArrayToGroup(pairing, policy[i].getBytes(), PairingUtils.PairingGroupType.G1);
                Element tm1 = tm.div( tabsPublicParam.getW()).getImmutable();
                e_h_PIi = pairing.pairing(tabsPublicParam.getH(),tbsSignature.getPIi().get(i) ).getImmutable();
                e_Ci = pairing.pairing(tbsSignature.getCi().get(i), tbsSignature.getCi().get(i).div(tm1)  ).getImmutable();
                if(!e_Ci.isEqual(e_h_PIi)){
                    res1 = false;
                }
            }
        }

        Boolean res2 = verify_nizk(tbsSignature.getNizk_temp());
        if (!res1) {
            System.out.println("TABS verify 1 fail");
            return res1;
        }
        if (!res2) {
            System.out.println("TABS verify nizk fail");
            return res2;
        }
        else {
//            System.out.println("TABS verify success");
            return true;
        }
    }

    public String trace(TABSSignature tbsSignature, TABSRevocationKey tabsRevocationKey, TABSPublicParam tabsPublicParam, Map<Element, String> idTable) {
        return idTable.get(tbsSignature.getSigma_Kid());
    }


    public static void main(String[] args) throws NoSuchAlgorithmException {
        PairingParameters pairingParameters = PairParameterUtils.getPairParameterFromString("a1_2_512");//composite order
        Pairing pairing = PairingFactory.getPairing(pairingParameters);
        TABS_MSP tabs = new TABS_MSP();
        TABSPublicParam tabsPublicParam = tabs.setup(pairingParameters);
        String[] userAttr = {"1", "2", "3", "7"};

        String id = "1hao";
        TABSSecretKey tabsSecretKey1 = tabs.keyGen( tabsPublicParam, id, userAttr);
        String message1 = "hello world";
        TABSSignature tbsSignature1 = tabs.sign(tabsPublicParam, message1.getBytes(), tabsSecretKey1, userAttr.length, userAttr);
        tabs.verify(tabsPublicParam, tbsSignature1, message1, userAttr.length, userAttr, tabsSecretKey1);
    }

}
