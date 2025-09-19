package fceds.tabs;

import basic.PairParameterUtils;
import basic.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.jpbc.PairingParameters;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import fceds.CPABE.MSP;
import fceds.tabs.DLIN.Matrix;
import fceds.tabs.DLIN.*;
import fceds.tabs.DLIN.Statement;
import fceds.tabs.DLIN.Vector;
import fceds.tabs.automorphicSignature.*;

import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * tabs in prime order symmetric order bilinear group
 */
public class TABS_MSP_Prime_link {
    public Map<Element, String> idTable = new HashMap<>();
    public AUT aut;//自同构签名
    public TABSMasterKey tabsMasterKey;
    public TABSRevocationKey tabsRevocationKey;//追踪私钥
    AUTPublicSecretKey autPublicSecretKey;

//    PairingParameters typeA1Params;
    TABS_DLIN nizk;
    Pairing pairing;

    public TABSPublicParam setup(Pairing pairing) {
        this.pairing = pairing;
        Element w = pairing.getG1().newRandomElement().getImmutable();//G1中元素
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element s = pairing.getZr().newRandomElement().getImmutable();
        Element g1 = g.powZn(s).getImmutable();
        Element h = pairing.getG1().newRandomElement().getImmutable();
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
//        Element rp = pairing.getZr().newRandomElement().getImmutable();
//        sigma_3 = sigma_3.mul(tabsPublicParam.getG().powZn(rp)).getImmutable();
//        sigma_1 = sigma_1.mul(tabsSecretKey.getKid().powZn(rp)).getImmutable();
        Element sigma_2 = tabsPublicParam.getG().powZn(t).getImmutable();

        long begin = System.currentTimeMillis();
        //nizk
        nizk = new TABS_DLIN(pairing);
        /**
//        //nizk for aut used for unlinkability
        Element Kid = tabsSecretKey.getKid().getImmutable();
        Element e_sigma1_g = pairing.pairing(sigma_1, tabsPublicParam.getG()).getImmutable();
//        Element e_K_sigma3 = pairing.pairing(Kid, sigma_3).getImmutable();
        Element e_Hm_sigma2 = pairing.pairing(Hm, sigma_2).getImmutable();
        Element e_ci_g = pairing.pairing(sumCi.mul(tabsPublicParam.getW().powZn(pairing.getZr().newElement(policy.length))), tabsPublicParam.getG1()).getImmutable();
        Element t0 = e_sigma1_g.mul(e_Hm_sigma2.invert()).mul(e_ci_g.invert()).getImmutable();
        AUTSignature autSignature = tabsSecretKey.getAutSignature();
        AUTPublicParam autPublicParam = tabsPublicParam.getAutPublicParam();
        AUTPublicKey autPublicKey = autPublicSecretKey.getAutPublicKey();
        Element autM = aut.changeMessageDH(pairing, autPublicParam, Kid).getM().getImmutable();
        Element[] y = new Element[]{Kid, autSignature.getA(), autSignature.getC(), autSignature.getD(), autSignature.getR(), autSignature.getS(), autM};

        Matrix S = Matrix.random(pairing.getZr(), y.length, 3);

        NewVector D = nizk.getCrs().iota(1, new Vector(y)).add( S.mulZn(nizk.getCrs().getU()) );
        Element t1 = pairing.getGT().newOneElement().getImmutable();
        Element e_K_H = pairing.pairing(autPublicParam.getK(), autPublicParam.getH()).getImmutable();
        List<Statement> statements_PPE = new ArrayList<>();
        statements_PPE.add( new Statement(new Vector(new Element[]{sigma_3}), null,
                 null, t0) );//TABS the second verify equation (sigma3,Kid) =
        statements_PPE.add( new Statement(new Vector(new Element[]{autPublicParam.getH(), autPublicParam.getF().invert().getImmutable()}),null, null, t1 ));//(c,h)=(f,d)----->(c,h)(f^-1,d) = 1
        statements_PPE.add( new Statement(new Vector(new Element[]{autPublicParam.getH(), autPublicParam.getG().invert().getImmutable()}),
                null, null, t1) );//(r,h)=(g,s)----->(r,h)(g^-1,s) = 1
        //(A,YD)=(KM,H)(T,S)----->(M,H^-1)(A,Y)(S,T^-1)(A,D) = (K,H)  here M is autM
        Element[][] gma = new Element[4][4];
        for(int i=0;i<4;i++){
            for(int j=0;j<4;j++){
                gma[i][j] =pairing.getZr().newZeroElement().getImmutable();
            }
        }
        gma[1][3] = pairing.getZr().newOneElement().getImmutable();
        Matrix gamma_PPE= new Matrix(gma);
        statements_PPE.add(new Statement(new Vector(new Element[]{autPublicParam.getH().invert().getImmutable(),
                autPublicKey.getHx(), autPublicParam.getT().invert().getImmutable(),pairing.getG1().newZeroElement().getImmutable()}),
               null, gamma_PPE, e_K_H)  );

        List<SingleProof_DLIN> proofs_PPE = new ArrayList<>();
        Matrix tmpS = new Matrix(new Element[][]{S.getRow(0)});
        SingleProof_DLIN proof = nizk.generateProof_PPE( statements_PPE.get(0),new Vector(new Element[]{y[0]}),tmpS,new NewVector(new TupleElement[]{D.get(0)}));
        proofs_PPE.add(proof);//TABS the second verify equation (sigma3,Kid) =

        tmpS = new Matrix(new Element[][]{S.getRow(2),S.getRow(3)});
        proof = nizk.generateProof_PPE( statements_PPE.get(1),new Vector(new Element[]{y[2],y[3]}),tmpS,new NewVector(new TupleElement[]{D.get(2),D.get(3)}));
        proofs_PPE.add(proof);//(c,h)=(f,d)----->(c,h)(f^-1,d) = 1

        tmpS = new Matrix(new Element[][]{S.getRow(4),S.getRow(5)});
        proof = nizk.generateProof_PPE( statements_PPE.get(2),new Vector(new Element[]{y[4],y[5]}),tmpS,new NewVector(new TupleElement[]{D.get(4),D.get(5)}));
        proofs_PPE.add(proof);//(r,h)=(g,s)----->(r,h)(g^-1,s) = 1

        tmpS = new Matrix(new Element[][]{S.getRow(6),S.getRow(1),S.getRow(5),S.getRow(3)});
        proof = nizk.generateProof_PPE( statements_PPE.get(3),new Vector(new Element[]{y[6],y[1],y[5],y[3]}),tmpS,
                new NewVector(new TupleElement[]{D.get(6),D.get(1),D.get(5),D.get(3)}));
        proofs_PPE.add(proof);  //(A,YD)=(KM,H)(T,S)----->(M,H^-1)(A,Y)(S,T^-1)(A,D) = (K,H)  here M is autM
        **/
//        for (int i = 0; i < proofs_PPE.size(); i++) {
//            boolean res = nizk.verify_PPE(statements_PPE.get(i),proofs_PPE.get(i));
//            if (res) {
//                System.out.println(i + " PPE verify ok");
//            } else {
//                System.out.println(i + " PPE verify fail");
//            }
//        }

        //nizk for msp
        Element[][] mspMatrix = MSP.creatMSP(policy.length, pairing);
        Matrix R_lamda = Matrix.random(pairing.getZr(), policy.length, 2);
        Matrix R_lamdaP = Matrix.random(pairing.getZr(), policy.length, 2);
        Matrix R_f = Matrix.random(pairing.getZr(), policy.length, 2);
        Matrix R_u = Matrix.random(pairing.getZr(), policy.length, 2);

        Element[] X_lamda = new Element[policy.length];
        Element[] X_lamdaP = new Element[policy.length];
        Element[] X_f = new Element[policy.length];
        Element[] X_u = new Element[policy.length];

        Element[] b = new Element[]{pairing.getZr().newOneElement().getImmutable()};
        Element[] b1 = new Element[]{pairing.getZr().newElement(-1).getImmutable(),pairing.getZr().newZeroElement().getImmutable()};
        Matrix gamma = new Matrix(new Element[][]{{pairing.getZr().newZeroElement().getImmutable(),pairing.getZr().newOneElement().getImmutable()},
                {pairing.getZr().newZeroElement().getImmutable(),pairing.getZr().newZeroElement().getImmutable()}});
        for (int i = 0; i < policy.length; i++) {
            X_lamda[i] = pairing.getZr().newOneElement().getImmutable();
            X_lamdaP[i] = X_lamda[i];
            X_f[i] = X_lamdaP[i];
            X_u[i] = X_lamdaP[i];
        }
        NewVector C_lamda = R_lamda!= null ?nizk.getCrs().iota_MME( new Vector(X_lamda) ).add( R_lamda.mulZn(nizk.getCrs().getV()) ) : null;
        NewVector C_lamdaP = R_lamdaP!= null ?nizk.getCrs().iota_MME( new Vector(X_lamdaP) ).add( R_lamdaP.mulZn(nizk.getCrs().getV()) ) : null;
        NewVector C_f = R_f!= null ?nizk.getCrs().iota_MME( new Vector(X_f) ).add( R_f.mulZn(nizk.getCrs().getV()) ) : null;
        NewVector C_u = R_u!= null ?nizk.getCrs().iota_MME( new Vector(X_u) ).add( R_u.mulZn(nizk.getCrs().getV()) ) : null;

        Vector x_lamda = new Vector(X_lamda);
        Matrix M = new Matrix(mspMatrix);
        List<Statement> statements_QE = new ArrayList<>();// statement for lamda
        List<SingleProof_DLIN> proofs_QE = new ArrayList<>();
        Statement tmp1 = new Statement(null, new Vector(M.getColumn(0)), null, tmpfi);
        statements_QE.add( tmp1 );
        proofs_QE.add(nizk.generateProof_QE( tmp1, x_lamda, R_lamda, C_lamda));
        Element zero = pairing.getZr().newZeroElement().getImmutable();
        Element one = pairing.getZr().newOneElement().getImmutable();
        //for lamda
        for (int i = 1; i < policy.length; i++) {
            Statement tmp = new Statement(null, new Vector(M.getColumn(i)), null, zero);
            statements_QE.add(tmp);
            proofs_QE.add(nizk.generateProof_QE(tmp, x_lamda, R_lamda, C_lamda));
        }
//      for fi
        for (int i = 0; i < policy.length; i++) {
            Statement tmp = new Statement(null, new Vector(b), null, one);
            statements_QE.add(tmp);
            Matrix tmpR = new Matrix(new Element[][]{{R_f.get(i,0),R_f.get(i,1)}});
            proofs_QE.add( nizk.generateProof_QE(tmp,new Vector(new Element[]{X_f[i]}),tmpR,new NewVector(new TupleElement[]{C_f.get(i)}) ));
        }
//        for (int i = 0; i < proofs_QE.size(); i++) {
//            boolean res = nizk.verify_QE(nizk.getCrs(), statements_QE.get(i), proofs_QE.get(i));
//            if (res) {
//                System.out.println(i + " QE verify ok");
//            } else {
//                System.out.println(i + " QE verify fail");
//            }
//        }

        // for lamdaP
        List<Statement> statements_QE_1 = new ArrayList<>();// statement for lamdaP
        List<SingleProof_DLIN> proofs_QE_1 = new ArrayList<>();
        for(int i=0;i<policy.length;i++){
            Statement tmp =new Statement(null,new Vector(b1),gamma,zero);
            statements_QE_1.add( tmp );
            Matrix tmpR = new Matrix(new Element[][]{R_lamdaP.getRow(i),R_f.getRow(i)});
            proofs_QE_1.add( nizk.generateProof_QE_u(tmp,new Vector(new Element[]{X_lamdaP[i],X_f[i]}),
                    tmpR  ,new NewVector(new TupleElement[]{C_lamdaP.get(i),C_f.get(i)}) )  );
        }
//        //for u
        for(int i=0;i<policy.length;i++){
            Statement tmp =  new Statement(null,null,gamma,one);
            statements_QE_1.add( tmp );
            Matrix tmpR = new Matrix(new Element[][]{R_u.getRow(i),R_lamdaP.getRow(i)});
            proofs_QE_1.add( nizk.generateProof_QE_u(tmp,new Vector(new Element[]{X_u[i],X_lamdaP[i]}),
                   tmpR,new NewVector( new TupleElement[]{C_u.get(i),C_lamdaP.get(i)}) ) );
        }

//        for (int i = 0; i < proofs_QE_1.size(); i++) {
//            boolean res = nizk.verify_QE_u(nizk.getCrs(), statements_QE_1.get(i), proofs_QE_1.get(i));
//            if (res) {
//                System.out.println(i + " QE_1 verify ok");
//            } else {
//                System.out.println(i + " QE_1 verify fail");
//            }
//        }

        long end = System.currentTimeMillis();
//        System.out.println("nizk time : "+(end-begin));
//        Element[][] Ctmp = new Element[][]{C_lamda,C_lamdaP,C_f,C_u};
        TABS_DLIN_Temp nizk_temp = new TABS_DLIN_Temp(null,null,statements_QE,proofs_QE, statements_QE_1,proofs_QE_1);
//        Element Hm = tabsPublicParam.G1.newElementFromBytes(message.getBytes());//hash消息
        TABSSignature tbsSignature = new TABSSignature();
        tbsSignature.setSigma_1(sigma_1);
        tbsSignature.setSigma_2(sigma_2);
        tbsSignature.setSigma_3(sigma_3);
        tbsSignature.setCi(Ci);
        tbsSignature.setPIi(PIi);
        tbsSignature.setKid(tabsSecretKey.getKid());
        tbsSignature.setSigma_Kid(tabsSecretKey.getAutSignature());
        tbsSignature.setNizk_temp_prime(nizk_temp);
        return tbsSignature;
    }

    public Boolean verify_nizk(TABS_DLIN_Temp nizk_temp){
        Boolean res =true;
//        for (int i = 0; i < nizk_temp.getProofs_PPE().size(); i++) {//for unlinkability
//            res = nizk.verify_PPE(nizk_temp.getStatements_PPE().get(i), nizk_temp.getProofs_PPE().get(i));
//            if (!res){
//                System.out.println(i + " PPE verify fail============");
////                return  false;
//            }
//        }
        for (int i = 0; i < nizk_temp.getProofs_QE().size(); i++) {
            res = nizk.verify_QE(nizk.getCrs(),nizk_temp.getStatements_QE().get(i), nizk_temp.getProofs_QE().get(i));
            if (!res) {
                System.out.println(i + " QE verify fail==============");
                return  false;
            }
        }
        for (int i = 0; i < nizk_temp.getProofs_QE_1().size(); i++) {
            res = nizk.verify_QE_u(nizk.getCrs(),nizk_temp.getStatements_QE_1().get(i), nizk_temp.getProofs_QE_1().get(i));
            if (!res) {
                System.out.println(i + " QE_1 verify fail");
                return false;
            }
        }
        return res;
    }

    public Boolean verify(TABSPublicParam tabsPublicParam, TABSSignature tbsSignature, String message, Integer l, String[] policy) {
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
        Boolean resNIZK = verify_nizk(tbsSignature.getNizk_temp_prime());
        if (!res1) {
            System.out.println("TABS verify 1 fail");
            return false;
        }if (!resNIZK) {
            System.out.println("TABS verify nizk fail");
            return false;
        }
        else {
//            System.out.println("==============TABS verify success===================");
            return true;
        }
    }

    public String trace(TABSSignature tbsSignature, TABSRevocationKey tabsRevocationKey, TABSPublicParam tabsPublicParam, Map<Element, String> idTable) {
        return idTable.get(tbsSignature.getSigma_Kid());
    }


    public static void main(String[] args) throws NoSuchAlgorithmException {
//        PairingParameters pairingParameters = PairParameterUtils.getPairParameterFromString("a_160_512");//composite order
        PairingParameters pairingParameters = PairParameterUtils.getPairParameterFromString("a_160_512");//prime order
//        Pairing pairing = PairingFactory.getPairing(pairingParameters);
        Pairing pairing = PairingFactory.getPairing("params/SS512.properties");

        TABS_MSP_Prime_link tabs = new TABS_MSP_Prime_link();
        TABSPublicParam tabsPublicParam = tabs.setup(pairing);
        String[] userAttr = {"1", "2", "3", "7"};
        String[] userAttr1 = {"1", "2", "3"};
        String[] policy = {"1", "2", "3"};
        String id = "1hao";
        TABSSecretKey tabsSecretKey1 = tabs.keyGen( tabsPublicParam, id, userAttr);
        TABSSecretKey tabsSecretKey2 = tabs.keyGen( tabsPublicParam, id, userAttr);

        String message1 = "hello world";
        TABSSignature tbsSignature1 = tabs.sign(tabsPublicParam, message1.getBytes(), tabsSecretKey1, policy.length, policy);
        tabs.verify(tabsPublicParam, tbsSignature1, message1, policy.length, policy);
        tabs.verify(tabsPublicParam, tbsSignature1, message1, policy.length, policy);


        String message2 = "hello world";
        TABSSignature tbsSignature2 = tabs.sign(tabsPublicParam, message2.getBytes(), tabsSecretKey2, policy.length, policy);
        tabs.verify(tabsPublicParam, tbsSignature2, message2, policy.length, policy);
        tabs.verify(tabsPublicParam, tbsSignature2, message2, policy.length, policy);

//       Element f=  pairing.getG1().newZeroElement().getImmutable();
//       Element f1=  pairing.getG1().newRandomElement().getImmutable();
//       Element z = pairing.getZr().newRandomElement().getImmutable();
//        Element z1 = pairing.getZr().newZeroElement().getImmutable();
//       long begin = System.currentTimeMillis();
//       f1.mulZn(z1);
//        long end = System.currentTimeMillis();
//        System.out.println("powZn: "+(end-begin));
//        begin = System.currentTimeMillis();
//        pairing.pairing(f1,f);
//        end = System.currentTimeMillis();
//        System.out.println("pairing: "+(end-begin));
    }
}
