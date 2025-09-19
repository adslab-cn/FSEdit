package p3s.pch.abe.generators;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import p3s.Params;
import p3s.pch.My_Util;
import p3s.pch.abe.Parameters.MasterSecretKey_FAME;
import p3s.pch.abe.Parameters.SecretKey_FAME;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;


public class FAMEKeyGenerator {

    public SecretKey_FAME genSecretKey(MasterSecretKey_FAME msk_fame, String[] attributes, Params params)  {
        Field Zr = params.curveParams.getZr();
        Field G1 = params.curveParams.getG1();
        int DLIN = params.DLIN ;

        // pick randomness
        ArrayList<Element> P = new ArrayList<>();  //ρ1,ρ2,ρ1+ρ2
        Element sum = Zr.newZeroElement(); //ρ1+ρ2
        for (int i=0; i<DLIN; i++) {
            Element rand = Zr.newRandomElement();
            P.add(rand);
            sum.add(rand);
        }

        // compute the BP term
        ArrayList<Element> BP = new ArrayList<>();
        for (int i=0; i<DLIN; i++) {
            Element BPi = msk_fame.getB().get(i).duplicate().mul(P.get(i));
            BP.add(BPi);
        }
        BP.add(sum);    // the last term is ρ1+ρ2

        // now compute g2^bp
        ArrayList<Element> SK0 = new ArrayList<>();
        for (int i=0; i<DLIN+1; i++) {
            Element g2_bp = msk_fame.getg2().duplicate().powZn(BP.get(i));
            SK0.add(g2_bp);
        }

        // compute SK_S
        Map<String, ArrayList<Element>> SK_S = new HashMap<>();
        ArrayList<Element> A = msk_fame.getA();
        Element g1 = msk_fame.getg1();
        for (String attr: attributes) {
            ArrayList<Element> key = new ArrayList<>();
            Element sigma_attr = Zr.newRandomElement();
            for (int t=0; t<DLIN; t++) {
                Element prod = G1.newOneElement();
                Element a_t = A.get(t);
                for (int l=0; l<DLIN+1; l++) {
                    String input_for_hash = attr + l + t;
                    Element hashed = G1.newElement();

                    My_Util.elementFromString(hashed, input_for_hash);  // H(y1t)  "SHA-1"

                    Element bp_at = BP.get(l).duplicate();      // b1*ρ1
                    bp_at.div(a_t);                             // b1*ρ1/at
                    hashed.powZn(bp_at);                        // H(y1t) ^ (b1*ρ1/at)
                    prod.mul(hashed);
                }
                Element sigma_attr_at = sigma_attr.duplicate();
                sigma_attr_at.div(a_t);                         // σ'/a_t
                Element g_sigma_attr_at = g1.duplicate();
                g_sigma_attr_at.powZn(sigma_attr_at);           // g ^ (σ'/a_t)
                prod.mul(g_sigma_attr_at);                      // prod *= (g ^ (σ'/a_t))
                key.add(prod);
            }
            Element minus_sigma_attr = sigma_attr.duplicate();
            minus_sigma_attr.mul(-1);                           // -σ
            key.add(g1.duplicate().powZn(minus_sigma_attr));     // g ^ (-σ)
            SK_S.put(attr, key);
        }

        // compute SKp
        ArrayList<Element> SKp = new ArrayList<>();
        ArrayList<Element> g_w = msk_fame.getG_w();
        Element sigma_p = Zr.newRandomElement();
        for (int t=0; t<DLIN; t++) {
            Element prod = g_w.get(t).duplicate();
            Element a_t = A.get(t);
            for (int l=0; l<DLIN+1; l++) {
                String input_for_hash = "01" + l + t;
                Element hashed = G1.newElement();

                My_Util.elementFromString(hashed, input_for_hash);      // H3 "SHA-1"

                Element bp_at = BP.get(l).duplicate();          // BP[l]
                bp_at.div(a_t);                                 // BP[l] / a_t
                hashed.powZn(bp_at);                            // H(01lt) ^ (BP[l] / a_t)
                prod.mul(hashed);                               // prod *= H(01lt) ^ (BP[l] / a_t)
            }
            Element sigma_div_at = sigma_p.duplicate();
            sigma_div_at.div(a_t);
            Element g_pow_sigma_div_at = g1.duplicate();
            g_pow_sigma_div_at.powZn(sigma_div_at);
            prod.mul(g_pow_sigma_div_at);
            SKp.add(prod);
        }
        Element minus_sigma = sigma_p.duplicate();
        minus_sigma.mul(-1);
        Element g_minus_sigma = g1.duplicate();
        g_minus_sigma.powZn(minus_sigma);
        Element g_w_DLIN = g_w.get(DLIN).duplicate();
        g_w_DLIN.mul(g_minus_sigma);                    // g^d3 * g^(-σ)
        SKp.add(g_w_DLIN);
        SecretKey_FAME sk_fame = new SecretKey_FAME(SK0,SK_S,SKp);
        return  sk_fame ;
    }

}
