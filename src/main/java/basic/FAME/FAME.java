package basic.FAME;

import basic.PairParameterUtils;
import basic.PairingUtils;
import basic.access.UnsatisfiedAccessControlException;
import basic.utils.MSP_ANDOR;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.HashMap;
import java.util.Map;

/**
 * FAME: Fast Attribute-based Message Encryption
 */
public class FAME {
    MSP_ANDOR msp;

    public FAMEPublicMasterKey setup(Pairing pairing,Element g,Element h,Element[] a,Element[] h_a,Element[] b,Element[] g_d,Element[] T) {
        FAMEPublicKey pk = new FAMEPublicKey(h, h_a, T);
        FAMEMasterKey msk = new FAMEMasterKey(g, h, a, b, g_d);
        FAMEPublicMasterKey res = new FAMEPublicMasterKey(pk, msk);
        return res;

    }
    public FAMEPublicMasterKey setup(Pairing pairing,Element g,Element h) {
//        Element g = pairing.getG1().newRandomElement().getImmutable();
//        Element h = pairing.getG2().newRandomElement().getImmutable();
        Element e_g_h = pairing.pairing(g, h).getImmutable();
        Element[] d = new Element[3];
        Element[] g_d = new Element[3];
        for (int i = 0; i < 3; i++) {
            d[i] = pairing.getZr().newRandomElement().getImmutable();
            g_d[i] = g.powZn(d[i]).getImmutable();
        }
        Element[] a = new Element[2];
        Element[] b = new Element[2];
        Element[] h_a = new Element[2];
        Element[] T = new Element[2];
        for (int i = 0; i < 2; i++) {
            a[i] = pairing.getZr().newRandomElement().getImmutable();
            b[i] = pairing.getZr().newRandomElement().getImmutable();
            h_a[i] = h.powZn(a[i]).getImmutable();
            T[i] = e_g_h.powZn((d[i].mul(a[i])).add(d[2])).getImmutable();
        }

        FAMEPublicKey pk = new FAMEPublicKey(h, h_a, T);
        FAMEMasterKey msk = new FAMEMasterKey(g, h, a, b, g_d);
        FAMEPublicMasterKey res = new FAMEPublicMasterKey(pk, msk);
        return res;

    }

    public FAMEAttrSecretKey keygen(Pairing pairing, FAMEMasterKey msk, String[] userAttrs) {
        Element[] sk0 = new Element[3];
        Element[] r = new Element[3];
        Element[] br = new Element[3];
        Element sum = pairing.getZr().newZeroElement().getImmutable();
        for (int i = 0; i < 2; i++) {
            r[i] = pairing.getZr().newRandomElement().getImmutable();
            sum = sum.add(r[i]).getImmutable();
            br[i] = r[i].mul(msk.getB()[i]).getImmutable();
            sk0[i] = msk.getH().powZn(br[i]).getImmutable();
        }
        br[2] = sum.getImmutable();
        sk0[2] = msk.getH().powZn(br[2]).getImmutable();
        Map<String, Element[]> sk_yt = new HashMap<>();
        for (int i = 0; i < userAttrs.length; i++) {
            Element sigma_y = pairing.getZr().newRandomElement().getImmutable();
            Element[] tm = new Element[3];
            for (int t = 0; t < 2; t++) {
                Element tempH = pairing.getG1().newOneElement().getImmutable();
                Element at = msk.getA()[t].getImmutable();
                for (int l = 0; l < 3; l++) {
                    String input_hash_string = userAttrs[i] + String.valueOf(l + 1) + String.valueOf(t + 1);
                    Element tmp = PairingUtils.MapByteArrayToGroup(pairing, input_hash_string.getBytes(), PairingUtils.PairingGroupType.G1);
                    Element p = br[l].div(at).getImmutable();
                    tmp = tmp.powZn(p).getImmutable();
                    tempH = tempH.mul(tmp).getImmutable();
                }
                tm[t] = tempH.mul( msk.getG().powZn(sigma_y.div(at)) ).getImmutable();
            }
            tm[2] = msk.getG().powZn(sigma_y.mul(-1)).getImmutable();
            sk_yt.put(userAttrs[i], tm);
        }
        Element sigma_p = pairing.getZr().newRandomElement().getImmutable();
        Element[] sk_tp = new Element[3];
        for (int t = 0; t < 2; t++) {
            Element tempH = msk.getG_d()[t].getImmutable();
            Element at = msk.getA()[t].getImmutable();
            for (int l = 0; l < 3; l++) {
                String input_hash_string = "01" + String.valueOf(l + 1) + String.valueOf(t + 1);
                Element tmp = PairingUtils.MapByteArrayToGroup(pairing, input_hash_string.getBytes(), PairingUtils.PairingGroupType.G1);
                Element p = br[l].div(at).getImmutable();
                tmp = tmp.powZn(p).getImmutable();
                tempH = tempH.mul(tmp).getImmutable();
            }
            sk_tp[t] = tempH.mul(msk.getG().powZn(sigma_p.div(at))).getImmutable();
        }
        sk_tp[2] = msk.getG_d()[2].mul(msk.getG().powZn(sigma_p.mul(-1))).getImmutable();
        FAMEAttrSecretKey res = new FAMEAttrSecretKey(sk0, sk_yt, sk_tp, userAttrs);
        return res;
    }

    /**
     * This is more efficient than the annotated method
     * @param pairing
     * @param pk
     * @param policy
     * @param msg
     * @return
     * @throws Exception
     */
    public FAMECipherText encrypt(Pairing pairing, FAMEPublicKey pk, String policy, Element msg) throws Exception {
//        long begin = System.currentTimeMillis();
        msp = new MSP_ANDOR();
        Map<String, Element[]> attr_row = msp.convert_policy_to_msp(pairing, policy);
//        long end = System.currentTimeMillis();
//        System.out.println("msp time: "+(end-begin));
        Element[] s = new Element[2];
        Element sum = pairing.getZr().newZeroElement().getImmutable();
        Element[] ct0 = new Element[3];
        Element ct_p = pairing.getGT().newOneElement().getImmutable();
        for (int i = 0; i < 2; i++) {
            s[i] = pairing.getZr().newRandomElement().getImmutable();
            ct0[i] = pk.getH_a()[i].powZn(s[i]).getImmutable();
            sum = sum.add(s[i]).getImmutable();
            ct_p = ct_p.mul(pk.getT()[i].powZn(s[i])).getImmutable();
        }
        ct0[2] = pk.getH().powZn(sum).getImmutable();
        ct_p = ct_p.mul(msg).getImmutable();
//        begin = System.currentTimeMillis();
        Map<String, Element[]> ct_il = new HashMap<>();
        for (String attr : attr_row.keySet()) {
            Element[] c = new Element[3];
            for (int l = 0; l < 3; l++) {
                Element tempH = pairing.getG1().newOneElement().getImmutable();
                for (int t = 0; t < 2; t++) {
                    String input_hash_string = attr + String.valueOf(l + 1) + String.valueOf(t + 1);
                    Element tmp = PairingUtils.MapByteArrayToGroup(pairing, input_hash_string.getBytes(), PairingUtils.PairingGroupType.G1);

                    for (int j = 0; j < attr_row.get(attr).length; j++) {
                        String input_hash_string_1 = "0" + String.valueOf(j + 1) + String.valueOf(l + 1) + String.valueOf(t + 1);
                        Element e = PairingUtils.MapByteArrayToGroup(pairing, input_hash_string_1.getBytes(), PairingUtils.PairingGroupType.G1);
                        e = e.powZn( attr_row.get(attr)[j]).getImmutable();
                        tmp = tmp.mul(e).getImmutable();
                    }
                    tmp =tmp.powZn(s[t]).getImmutable();
                    tempH =tempH.mul(tmp).getImmutable();
                }
                c[l] = tempH;
            }
            ct_il.put(attr, c);
        }
//        end = System.currentTimeMillis();
//        System.out.println("ct il time 2 : "+(end-begin));
        FAMECipherText res = new FAMECipherText(ct0, ct_p, ct_il);
        res.setMsg(msg);
        res.setPolicy(policy);
        return res;
    }

    public Element decrypt(Pairing pairing, FAMEPublicKey pk, FAMECipherText ct, FAMEAttrSecretKey sk) throws Exception {
        String[] miniStisfy = msp.checkAttrIsSatisfyPolicy(ct.getPolicy(), sk.getAttrs());
        if (miniStisfy.length == 0) {
            throw new UnsatisfiedAccessControlException("Invalid access structure or attributes. Unable to reconstruct coefficients.");
        }
        Element num = pairing.getGT().newOneElement().getImmutable();
        Element den = pairing.getGT().newOneElement().getImmutable();
        for (int i = 0; i < 3; i++) {
            Element tmp_c = pairing.getG1().newOneElement().getImmutable();
            Element tmp_sk = pairing.getG1().newOneElement().getImmutable();
            for (String attr : miniStisfy) {
                tmp_c =tmp_c.mul(ct.getCt_il().get(attr)[i]).getImmutable();
                tmp_sk = tmp_sk.mul(sk.getSk_yt().get(attr)[i]).getImmutable();
            }
            num = num .mul( pairing.pairing(tmp_c,sk.getSk0()[i] )).getImmutable();
            tmp_sk = tmp_sk.mul(sk.getSk_tp()[i]).getImmutable();
            den = den.mul( pairing.pairing(tmp_sk,ct.getCt0()[i])).getImmutable();
        }
        Element decryptMsg =  num.mul( ct.getCt_p()).div(den);
        if(decryptMsg.isEqual(ct.getMsg())){
//            System.out.println("=========fame decrypt success========");
            return decryptMsg;
        }else{
            System.out.println("=========fame decrypt fail========");
            return null;
        }
    }

    public static void main( String[] args){
        String pairingParameterPath = "params/SS1024.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
//        Pairing pairing = PairParameterUtils.getPairingFromString("d_param");//asymmetric
        Element t1 = pairing.getZr().newOneElement().getImmutable();
        Element t2 = pairing.getZr().newOneElement().getImmutable();
        long begin1 = System.currentTimeMillis();
        t1.div(t2).getImmutable();
        long end1 = System.currentTimeMillis();
        System.out.println("div time: "+(end1-begin1));
        FAME fame = new FAME();
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        FAMEPublicMasterKey publicMasterKey = fame.setup(pairing,g,h);
        String accessPolicy = "((ONE and THREE) or (TWO and FOUR))";
        String[] attrs=new String[]{"ONE","THREE","TWO"};
        long begin = System.currentTimeMillis();
        FAMEAttrSecretKey attrSecretKey = fame.keygen(pairing,publicMasterKey.getFameMasterKey(),attrs);
        long end = System.currentTimeMillis();
        System.out.println("keygen time: "+(end-begin));
        Element msg = pairing.getGT().newRandomElement().getImmutable();
        try {
            begin = System.currentTimeMillis();
            FAMECipherText cipherText = fame.encrypt(pairing,publicMasterKey.getFamePublicKey(),accessPolicy,msg);
            end = System.currentTimeMillis();
            System.out.println("encrypt time: "+(end-begin));
            begin = System.currentTimeMillis();
            Element res = fame.decrypt(pairing,publicMasterKey.getFamePublicKey(),cipherText,attrSecretKey);
            end = System.currentTimeMillis();
            System.out.println("decryt time: "+(end-begin));
        }catch (Exception e){
           e.printStackTrace();
        }

    }

}
