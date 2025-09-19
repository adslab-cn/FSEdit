package p3s.pch.abe.generators;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import p3s.Params;
import p3s.pch.abe.Parameters.MasterKeyPair_FAME;
import p3s.pch.abe.Parameters.MasterPublicKey_FAME;
import p3s.pch.abe.Parameters.MasterSecretKey_FAME;

import java.util.ArrayList;

public class FAMEPublicParameterGenerator {
    private Params params;

    Field G1, G2, GT, Zr;
    Element g1,g2;

    public FAMEPublicParameterGenerator(Params params){
        this.params=params;
    }
    public MasterKeyPair_FAME genKeyPair() {
        int DLIN = params.DLIN ;
        G1 = params.curveParams.getG1();
        G2 = params.curveParams.getG2();
        GT = params.curveParams.getGT();
        Zr = params.curveParams.getZr();

        // pick a random element from the two source groups
        g1 = params.g;
        g2 = params.h;

        // a1 a2,b1 b2
        ArrayList<Element> A = new ArrayList<>();
        ArrayList<Element> B = new ArrayList<>();
        for (int i=0; i<DLIN; i++) {
            A.add(Zr.newRandomElement());
            B.add(Zr.newRandomElement());
        }

        ArrayList<Element> W = new ArrayList<>();
        for (int i=0; i<DLIN+1; i++) {
            W.add(Zr.newRandomElement());       // w1, w2, w3
        }

        //get e(g1,g2) pair
        Element e_g1g2 = params.curveParams.pairing(g1, g2);

        // compute the g2^a
        ArrayList<Element> Q = new ArrayList<>();
        for (int i=0; i<DLIN; i++) {
            Q.add(g2.duplicate().powZn(A.get(i)));
        }
        Q.add(g2);


        // compute the e(g1, g2)^(wa+w3) term
        ArrayList<Element> T = new ArrayList<>();
        for (int i=0; i<DLIN; i++) {
            Element wa_w3 = W.get(i).duplicate().mul(A.get(i)).add(W.get(DLIN));  // W[i] * A[i] + W[2]
            Element e_g1g2_waw = e_g1g2.duplicate().powZn(wa_w3);                     // e(g1, g2)^(wa+w3)
            T.add(e_g1g2_waw);
        }

        // compute the g^w term
        ArrayList<Element> g_w = new ArrayList<>();
        for (int i=0; i<DLIN+1; i++) {
            g_w.add(g1.duplicate().powZn(W.get(i)));
        }


        MasterPublicKey_FAME mpk_FAME = new MasterPublicKey_FAME(g2,Q,T, params.curveParams) ;// the public key
        MasterSecretKey_FAME msk_FAME = new MasterSecretKey_FAME(A,B,g1,g2,g_w);// the master secret key
        MasterKeyPair_FAME masterKeyPair_FAME = new MasterKeyPair_FAME(mpk_FAME,msk_FAME);// keypair

        return masterKeyPair_FAME;
    }


}
