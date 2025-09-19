package basic.EQS;

import java.util.ArrayList;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;

/**
 * EIUSS used 2018 EQS scheme
 * this eqs is used for sign message from G2 in Multiplicative  group
 * 2019,"Structure-Preserving Signatures on Equivalence Classes and Constant-Size Anonymous Credentials"
 */
public class EQS_G2Message_Mul {

    public EQSPublicParam bGGen(Pairing curveParams, Integer L) {
        EQSPublicParam eqsPublicParam = new EQSPublicParam();
        Element P = curveParams.getG2().newRandomElement().getImmutable();
        Element P1 = curveParams.getG1().newRandomElement().getImmutable();
        eqsPublicParam.setP(P);//P is a element in G1
        eqsPublicParam.setP1(P1);//P' is a element G2 in G2
        eqsPublicParam.setL(L);
        return eqsPublicParam;
    }

    public EQSPublicParam bGGen(Pairing curveParams, Integer L, Element P, Element P1) {
        EQSPublicParam eqsPublicParam = new EQSPublicParam();
        eqsPublicParam.setP(P);//P is a element in G1
        eqsPublicParam.setP1(P1);//P' is a element G2 in G2
        eqsPublicParam.setL(L);
        return eqsPublicParam;
    }

    /**
     * generate the public key and master key for eqs
     *
     * @return public and master key
     */
    public EQSPublicSecretKey keyGen(Pairing curveParams, EQSPublicParam eqsPublicParam) {
        EQSSecretKey eqsSecretKey = new EQSSecretKey();
        ArrayList<Element> xi = new ArrayList<>();
        for (int i = 0; i < eqsPublicParam.getL(); i++) {
            xi.add(curveParams.getZr().newRandomElement().getImmutable());
        }
        eqsSecretKey.setXi(xi);
        EQSPublicKey eqsPubKey = new EQSPublicKey();
        ArrayList<Element> Xi = new ArrayList<>();
        for (int i = 0; i < eqsPublicParam.getL(); i++) {
            Xi.add(eqsPublicParam.getP1().powZn(eqsSecretKey.getXi().get(i)).getImmutable());
        }
        eqsPubKey.setXi(Xi);
        EQSPublicSecretKey eqsPublicSecretKey = new EQSPublicSecretKey();
        eqsPublicSecretKey.setEqsPublicKey(eqsPubKey);
        eqsPublicSecretKey.setEqsSecretKey(eqsSecretKey);
        return eqsPublicSecretKey;
    }

    /**
     * sign message
     *
     * @param M            message
     * @param eqsSecretKey secret key
     * @return signature
     */
    public EQSSignature sign(Pairing curveParams, EQSPublicParam eqsPublicParam, ArrayList<Element> M, EQSSecretKey eqsSecretKey) {
//        long begin=System.currentTimeMillis();
        EQSSignature eqsSignature = new EQSSignature();
        Element y = curveParams.getZr().newRandomElement().getImmutable();
        Element Z = curveParams.getG2().newOneElement().getImmutable();
        for (int i = 0; i < eqsPublicParam.getL(); i++) {
            Z = Z.mul(M.get(i).powZn(eqsSecretKey.getXi().get(i))).getImmutable();
        }
        Element Z2 = Z.powZn(y).getImmutable();
        eqsSignature.setZ2(Z2);
        Element Y = eqsPublicParam.getP().powZn(y.invert()).getImmutable();
        Element Y1 = eqsPublicParam.getP1().powZn(y.invert()).getImmutable();
        eqsSignature.setY(Y);
        eqsSignature.setY1(Y1);
        eqsSignature.setM(M);
//        long end=System.currentTimeMillis();
//        System.out.println("eqs sign time: "+String.valueOf(end-begin)+" ms");
        return eqsSignature;
    }

    /**
     * generate a new signature for modified message  from the original signature
     *
     * @param eqsSignature original signature
     * @param eqsPubKey    public key
     * @param p            Message change variable
     * @return new signature
     */
    public EQSSignature chgRep(Pairing curveParams, EQSPublicParam eqsPublicParam, EQSSignature eqsSignature, Element p, EQSPublicKey eqsPubKey) {
//        long begin=System.currentTimeMillis();
        EQSSignature chSignature = new EQSSignature();
        Element y1 = curveParams.getZr().newRandomElement().getImmutable();
        Element Z2 = eqsSignature.getZ2().powZn(y1.mul(p)).getImmutable();
        chSignature.setZ2(Z2);
        Element Y = eqsSignature.getY().powZn(y1.invert()).getImmutable();
        chSignature.setY(Y);
        Element Y1 = eqsSignature.getY1().powZn(y1.invert()).getImmutable();
        chSignature.setY1(Y1);
        ArrayList<Element> M = new ArrayList<>();
        for (int i = 0; i < eqsPublicParam.getL(); i++) {
            Element me = eqsSignature.getM().get(i);
            me = me.powZn(p).getImmutable();
            M.add(me);
        }
        chSignature.setM(M);
//        long end=System.currentTimeMillis();
//        System.out.println("eqs change time: "+String.valueOf(end-begin)+" ms");
        return chSignature;
    }

    /**
     * the signature verify algorithm
     *
     * @param eqsSignature signature
     * @param eqsPubKey    public key
     * @return return a boolean value to indicate whether the signature is valid
     */
    public Boolean verify(Pairing curveParams, EQSPublicParam eqsPublicParam, EQSSignature eqsSignature, EQSPublicKey eqsPubKey) {
//        long begin=System.currentTimeMillis();
        Element e_Mi_Xi = curveParams.getGT().newOneElement().getImmutable();
        for (int i = 0; i < eqsPublicParam.getL(); i++) {
            e_Mi_Xi = e_Mi_Xi.mul(curveParams.pairing(eqsPubKey.getXi().get(i),eqsSignature.getM().get(i))).getImmutable();
        }
        Element e_Z2_Y1 = curveParams.pairing(eqsSignature.getY1(),eqsSignature.getZ2()).getImmutable();
        Element e_P_Y1 = curveParams.pairing(eqsSignature.getY1(),eqsPublicParam.getP()).getImmutable();
        Element e_Y_P1 = curveParams.pairing(eqsPublicParam.getP1(),eqsSignature.getY()).getImmutable();
        if (!e_Mi_Xi.isEqual(e_Z2_Y1)) {
            System.out.println("EQS verify error1");
            return false;
        } else if (!e_P_Y1.isEqual(e_Y_P1)) {
            System.out.println("EQS verify error3");
            return false;
        }
//        long end=System.currentTimeMillis();
//        System.out.println("eqs verify time: "+String.valueOf(end-begin)+" ms");
        return true;
    }

    /**
     * generate message
     *
     * @return a message list
     */ ArrayList<Element> getMessage(Pairing curveParams, EQSPublicParam eqsPublicParam) {
        ArrayList<Element> M = new ArrayList<>();
        for (int i = 0; i < eqsPublicParam.getL(); i++) {
            M.add(curveParams.getG2().newRandomElement().getImmutable());
        }
        return M;
    }
}
