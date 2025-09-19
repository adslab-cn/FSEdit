package basic.EQS;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import java.util.ArrayList;

/**
 * 2014,"Structure-Preserving Signatures on Equivalence Classes and their Application to Anonymous Credentials"
 */
public class EQS {

    public EQSSecretKey eqsSecretKey;//
    public EQSPublicKey eqsPubKey;//

    public EQSPublicParam bGGen(Pairing curveParams, Integer L) {
        EQSPublicParam eqsPublicParam = new EQSPublicParam();
        Element P = curveParams.getG1().newRandomElement().getImmutable();
        Element P1 = curveParams.getG2().newRandomElement().getImmutable();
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
        Element x = curveParams.getZr().newRandomElement().getImmutable();
        eqsSecretKey.setX(x);
        ArrayList<Element> xi = new ArrayList<>();
        for (int i = 0; i < eqsPublicParam.getL(); i++) {
            xi.add(curveParams.getZr().newRandomElement().getImmutable());
        }
        eqsSecretKey.setXi(xi);
        EQSPublicKey eqsPubKey = new EQSPublicKey();
        Element X = eqsPublicParam.getP1().mulZn(eqsSecretKey.getX()).getImmutable();
        eqsPubKey.setX(X);
        ArrayList<Element> Xi = new ArrayList<>();
        for (int i = 0; i < eqsPublicParam.getL(); i++) {
            Xi.add(X.mulZn(eqsSecretKey.getXi().get(i)).getImmutable());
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
        Element Z = curveParams.getG1().newZeroElement().getImmutable();
        for (int i = 0; i < eqsPublicParam.getL(); i++) {
            Z = Z.add(M.get(i).mulZn(eqsSecretKey.getXi().get(i))).getImmutable();
        }
        Element Z1 = Z.mulZn(eqsSecretKey.getX()).getImmutable();
        eqsSignature.setZ1(Z1);
        Element Z2 = Z.mulZn(y).getImmutable();
        eqsSignature.setZ2(Z2);
        Element Y = eqsPublicParam.getP().mulZn(y).getImmutable();
        Element Y1 = eqsPublicParam.getP1().mulZn(y).getImmutable();
        eqsSignature.setY(Y);
        eqsSignature.setY1(Y1);
        eqsSignature.setM(M);
//        long end=System.currentTimeMillis();
//        System.out.println("eqs sign time"+String.valueOf(end-begin)+"ms");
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
        Element Z1 = eqsSignature.getZ1().mulZn(p).getImmutable();
//        chSignature.Z1 = eqsSignature.Z1.duplicate().mulZn(p).getImmutable();
        chSignature.setZ1(Z1);
        Element Z2 = eqsSignature.getZ2().mulZn(y1.mul(p)).getImmutable();
        chSignature.setZ2(Z2);
//        chSignature.Z2 = eqsSignature.Z2.duplicate().mulZn(y1.duplicate().mul(p)).getImmutable();
        Element Y = eqsSignature.getY().mulZn(y1).getImmutable();
        chSignature.setY(Y);
//        chSignature.Y = eqsSignature.Y.duplicate().mulZn(y1).getImmutable();
        Element Y1 = eqsSignature.getY1().mulZn(y1).getImmutable();
        chSignature.setY1(Y1);
//        chSignature.Y1 = eqsSignature.Y1.duplicate().mulZn(y1).getImmutable();
        ArrayList<Element> M = new ArrayList<>();
        for (int i = 0; i < eqsPublicParam.getL(); i++) {
            Element me = eqsSignature.getM().get(i);
            me = me.mulZn(p).getImmutable();
            M.add(me);
        }
        chSignature.setM(M);
//        long end=System.currentTimeMillis();
//        System.out.println("eqs change time"+String.valueOf(end-begin)+"ms");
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
        Element e_Z1_P1 = curveParams.pairing(eqsSignature.getZ1(), eqsPublicParam.getP1()).getImmutable();
        for (int i = 0; i < eqsPublicParam.getL(); i++) {
            e_Mi_Xi = e_Mi_Xi.mul(curveParams.pairing(eqsSignature.getM().get(i), eqsPubKey.getXi().get(i))).getImmutable();
        }
        Element e_Z1_Y1 = curveParams.pairing(eqsSignature.getZ1(), eqsSignature.getY1()).getImmutable();
        Element e_Z2_X = curveParams.pairing(eqsSignature.getZ2(), eqsPubKey.getX()).getImmutable();
        Element e_P_Y1 = curveParams.pairing(eqsPublicParam.getP(), eqsSignature.getY1()).getImmutable();
        Element e_Y_P1 = curveParams.pairing(eqsSignature.getY(), eqsPublicParam.getP1()).getImmutable();
        if (!e_Mi_Xi.isEqual(e_Z1_P1)) {
            System.out.println("EQS verify error1");
            return false;
        } else if (!e_Z1_Y1.isEqual(e_Z2_X)) {
            System.out.println("EQS verify error2");
            return false;
        } else if (!e_P_Y1.isEqual(e_Y_P1)) {
            System.out.println("EQS verify error3");
            return false;
        }
//        long end=System.currentTimeMillis();
//        System.out.println("ǩ����֤ʱ�䣺"+String.valueOf(end-begin)+"ms");
        return true;
    }

    /**
     * generate message
     *
     * @return a message list
     */
    public ArrayList<Element> getMessage(Pairing curveParams, EQSPublicParam eqsPublicParam) {
        ArrayList<Element> M = new ArrayList<>();
        for (int i = 0; i < eqsPublicParam.getL(); i++) {
            M.add(curveParams.getG1().newRandomElement().getImmutable());
        }
        return M;
    }

}
