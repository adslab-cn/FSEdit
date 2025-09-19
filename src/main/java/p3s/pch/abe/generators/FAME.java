package p3s.pch.abe.generators;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import p3s.Params;
import p3s.pch.My_Util;
import p3s.pch.abe.Parameters.*;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;


public class FAME {
    private Params params ;
    private  int DLIN ;
    Field G1, G2, GT, Zr;
    protected MasterPublicKey_FAME mpk;

    public FAME(Params params) {
        this.params = params;
        this.DLIN = params.DLIN;
        G1 = params.curveParams.getG1();
        G2 = params.curveParams.getG2();
        GT = params.curveParams.getGT();
        Zr = params.curveParams.getZr();
    }



    // Generates master public key and master secret key.
    public MasterKeyPair_FAME setup() {
        FAMEPublicParameterGenerator famePublicParameterGenerator = new FAMEPublicParameterGenerator(params);
        MasterKeyPair_FAME masterKeyPair_fame = famePublicParameterGenerator.genKeyPair();
        mpk=masterKeyPair_fame.getMpk_FAME();
        return masterKeyPair_fame ;
    }
    //Generates secret key
    public SecretKey_FAME genkey(MasterSecretKey_FAME msk_fame, String[] attributes){
        FAMEKeyGenerator fameKeyGenerator = new FAMEKeyGenerator();
        SecretKey_FAME secretKey_fame = fameKeyGenerator.genSecretKey(msk_fame,attributes,params);
        return secretKey_fame ;
    }

    public CipherText_FAME encrypt(String policy_str, byte[] plaintext)  {
        //byte[] plaintext = message.getBytes();

        // generate intermediate AES key:
        Element k = Zr.newRandomElement();
        Element r = Zr.newRandomElement();
        //encode k,r to K
        byte[] bytes_kr = My_Util.elementsToBytes(k, r, Zr.getLengthInBytes());
        Element K = GT.newElementFromBytes(bytes_kr);

        // MSP:
        Map<String, int[]> msp = MSP.convert_policy_to_msp(policy_str);
        int num_cols = msp.size();
        // 计算u1，u2 =H(r,A) ;
        ArrayList<Element> u = new ArrayList<>();
        Element sum = Zr.newZeroElement();
        for (int i=0; i<DLIN; i++) {
            Element rand = r.duplicate().mul(BigInteger.valueOf(i+r.hashCode())); //
            String input_for_hash = rand+policy_str ;
            My_Util.elementFromString(rand,input_for_hash);
            u.add(rand);
            sum.add(rand);
        }

        // 计算CT0
        ArrayList<Element> CT_0 = new ArrayList<>();
        ArrayList<Element> g2_a = mpk.getQ();
        for (int i=0; i<DLIN; i++) {
            Element g2Au = g2_a.get(i).duplicate();
            g2Au.powZn(u.get(i));
            CT_0.add(g2Au);
        }
        Element g2_u1u2 = g2_a.get(DLIN).duplicate();
        g2_u1u2.powZn(sum);
        CT_0.add(g2_u1u2);

        // pre-compute hashes
        ArrayList<ArrayList<ArrayList<Element>>> hash_table = new ArrayList<>();
        for (int j=0; j<num_cols; j++) {
            ArrayList<ArrayList<Element>> x = new ArrayList<>();
            String input_for_hash1 = "0" + (j+1);
            for (int l=0; l<DLIN+1; l++) {
                ArrayList<Element> y = new ArrayList<>();
                String input_for_hash2 = input_for_hash1 + l;
                for (int t=0; t<DLIN; t++) {
                    String input_for_hash3 = input_for_hash2 + t;
                    Element hashed_value = G1.newElement();
                    My_Util.elementFromString(hashed_value, input_for_hash3);
                    y.add(hashed_value);
                }
                x.add(y);
            }
            hash_table.add(x);
        }
        // 计算CT
        Map<String, ArrayList<Element>> CT = new HashMap<>();
        for (Map.Entry<String, int []> entry : msp.entrySet()){
            String attr = entry.getKey();
            int [] row = entry.getValue();
            ArrayList<Element> ct = new ArrayList<>();
            for (int l=0; l<DLIN+1; l++) {
                Element prod = G1.newOneElement();
                int cols = row.length;
                for (int t=0; t<DLIN; t++) {
                    String input_for_hash = attr + l + t;
                    Element prod1 = G1.newElement();
                    My_Util.elementFromString(prod1, input_for_hash);
                    for (int j=0; j<cols; j++) {
                        Element row_j = Zr.newElement(row[j]);
                        Element hash_table_jlt = hash_table.get(j).get(l).get(t).duplicate();
                        hash_table_jlt.powZn(row_j);
                        prod1.mul(hash_table_jlt);
                    }
                    Element prod_pow_u = prod1.duplicate();
                    prod_pow_u.powZn(u.get(t));
                    prod.mul(prod_pow_u);
                }
                ct.add(prod);
            }
            CT.put(attr, ct);
        }

        // 计算CT
        Element CTp = GT.newOneElement();
        for (int i=0; i<DLIN; i++) {
            Element e_g1g2_wA_pow_u = mpk.getT().get(i).duplicate();
            e_g1g2_wA_pow_u.powZn(u.get(i));
            CTp.mul(e_g1g2_wA_pow_u);
        }
        CTp.mul(K);
        // encrypted message:
        byte[] aesBuf = AESCoder.encrypt(k.toBytes(), plaintext); // AES encrypt
        CipherText_FAME cipherText = new CipherText_FAME(policy_str,CT_0,CT,CTp,aesBuf);
        return cipherText;
    }

    public byte[] decrypt(SecretKey_FAME key, CipherText_FAME ct)  {
        //检查是否满足访问策略
        for (String attr : ct.getCT().keySet()) {
            if (!key.getSK_S().containsKey(attr)) {
                System.err.println("Policy not satisfied. ("+attr+")");
                System.exit(2);
            }
        }
        // decrypt the intermediate AES key:
        Element prod1_sum = GT.newOneElement();
        Element prod2_den = GT.newOneElement();
        for (int i=0; i<DLIN+1; i++) {
            Element prod_sk = G1.newOneElement(); //prod_sk =Πsk
            Element prod_ct = G1.newOneElement();
            for (String node : ct.getCT().keySet()) {
                String attr = node;             // will be useful if MSP is complete
                prod_sk.mul(key.getSK_S().get(attr).get(i));
                prod_ct.mul(ct.getCT().get(attr).get(i));
            }
            Element kp_prod_sk = key.getSKp().get(i).duplicate();
            kp_prod_sk.mul(prod_sk);  // kp_prod_sk = skp*Πsk
            prod1_sum.mul(mpk.getPairing().pairing(prod_ct, key.getSK0().get(i)));
            prod2_den.mul(mpk.getPairing().pairing(kp_prod_sk, ct.getCT_0().get(i)));

        }
        //AES Key : Kp
        Element Kp = ct.getCTp().duplicate();
        Kp.mul(prod1_sum);
        Kp.div(prod2_den);
        //decode Kp to k,r
        byte[] bytes_kr = Kp.duplicate().toBytes();
        Element[] elements = My_Util.bytesToElements(bytes_kr, Zr.getLengthInBytes(), Zr);
        Element k =elements[0];
        //Element r = elements[1];

        // Use the AES key to decrypt the message:
        return AESCoder.decrypt(k.toBytes(), ct.getAesBuf());
    }





}
