package fceds.FCEDS;

import basic.PairParameterUtils;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.jpbc.PairingParameters;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.*;

public class TDSCMain {
    public static void main(String[] args){
        try {
//            testOrignTDSC();
            testTDSC_MSP();
        }catch (Exception e){
            e.printStackTrace();
        }
    }

    public static void testOrignTDSC()throws Exception{
        Pairing pairing = PairParameterUtils.getPairingFromString("d_param");
        String[] dwAttr = {"200","201","202","203"};
        String[] auAttr = {"200","201","202","204"};
        String[] absPolicy = {"200","201","202","203","204"};
        Integer L = 10;
        TDSC tdsc = new TDSC(pairing);
        TDSCMasterSecretKey msk = tdsc.setup(pairing,L);
        DWPublicSecretKey dwPublicSecretKey = tdsc.kGenDW(pairing,tdsc.mpk,msk,dwAttr,"dw1");
        AUAttrSecretKey auAttrSecretKey = tdsc.kGenAU(pairing,tdsc.mpk,msk,auAttr,"au1");

        List<Integer> am = new ArrayList<>(Arrays.asList(0,1,2));
        String message="00,11,22,33,44,55,66,77,88,99";
        String policy = "200 and 201 and 202";//the policy for ABE
        String[] re = message.split(",");
        List<byte[]> m = new ArrayList<>();
        for(int i=0;i<re.length;i++){
            m.add(re[i].getBytes());
        }

        TDSCSignature tdscSignature = tdsc.sign(pairing,tdsc.mpk,message,m,policy,absPolicy,dwPublicSecretKey,am);
        tdsc.verify(pairing,tdsc.mpk,dwPublicSecretKey,policy,absPolicy,tdscSignature.getMessage(),tdscSignature,dwPublicSecretKey.getAskdID_SDW());

        List<Integer> dm = new ArrayList<>(Arrays.asList(0,1));//允许修改的消息的下标
        String messageChg="01,10,22,33,44,55,66,77,88,99";
        List<byte[]> msan = m;
        msan.set(0,"01".getBytes());
        msan.set(1,"10".getBytes());
        TDSCSignature tdscSignatureChg = tdsc.signChg(pairing,tdsc.mpk,dwPublicSecretKey,messageChg,msan,policy,absPolicy,tdscSignature,dm,auAttrSecretKey);
        tdsc.verify(pairing,tdsc.mpk,dwPublicSecretKey,policy,absPolicy,tdscSignatureChg.getMessage(),tdscSignatureChg,auAttrSecretKey.getABS_AskaID_SAU());

        List<Integer> dm1 = new ArrayList<>(Arrays.asList(0));//允许修改的消息的下标
        String messageChg1="64,10,22,33,44,55,66,77,88,99";
        List<byte[]> msan1 = m;
        msan1.set(0,"64".getBytes());
        //one person multi sanitize ,change message that has been sanitized
        TDSCSignature tdscSignatureChg1 = tdsc.signChg(pairing,tdsc.mpk,dwPublicSecretKey,messageChg1,msan1,policy,absPolicy,tdscSignatureChg,dm1,auAttrSecretKey);
        tdsc.verify(pairing,tdsc.mpk,dwPublicSecretKey,policy,absPolicy,tdscSignatureChg1.getMessage(),tdscSignatureChg1,auAttrSecretKey.getABS_AskaID_SAU());

        //one person new sanitize,change original message
        List<Integer> dm_2 = new ArrayList<>(Arrays.asList(1));//允许修改的消息的下标
        String messageChg_2="00,10,22,33,44,55,66,77,88,99";
        List<byte[]> msan_2 = m;
        msan_2.set(1,"10".getBytes());
        TDSCSignature tdscSignatureChg_2 = tdsc.signChg(pairing,tdsc.mpk,dwPublicSecretKey,messageChg_2,msan_2,policy,absPolicy,tdscSignature,dm_2,auAttrSecretKey);
        tdsc.verify(pairing,tdsc.mpk,dwPublicSecretKey,policy,absPolicy,tdscSignatureChg_2.getMessage(),tdscSignatureChg_2,auAttrSecretKey.getABS_AskaID_SAU());
    }


    public static void testTDSC_MSP()throws Exception{
        String pairingParameterPath = "params/SS512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
//        Pairing pairing = PairParameterUtils.getPairingFromString("d_param");
//        PairingParameters typeA1Params = PairParameterUtils.getPairParameterFromString("a_160_512");

        String policy = "200 and 201 and 202";//ABE的policy
//        String[] dwAttr = {"200","201","202","203"};
        String[] dwAttr = {"200","201","202"};
        String[] auAttr = {"200","201","202"};
        Integer L = 10;
//        TDSC_MSP tdsc = new TDSC_MSP(pairing,typeA1Params);
        TDSC_MSP_link tdsc = new TDSC_MSP_link(pairing);
        TDSCMasterSecretKey msk = tdsc.setup(pairing,L);
        DWPublicSecretKey dwPublicSecretKey = tdsc.kGenDW(pairing,tdsc.mpk,msk,dwAttr,"dw1");
        AUAttrSecretKey auAttrSecretKey = tdsc.kGenAU(pairing,tdsc.mpk,msk,auAttr,"au1");

        List<Integer> am = new ArrayList<>(Arrays.asList(0,1,2));
        String message="00,11,22,33,44,55,66,77,88,99";

        String[] re = message.split(",");
        List<byte[]> m = new ArrayList<>();
        for(int i=0;i<re.length;i++){
            m.add(re[i].getBytes());
        }
        Map<String, Long> detailTime = new HashMap<>();
        TDSCSignature tdscSignature = tdsc.sign(pairing,tdsc.mpk,message,m,policy,dwPublicSecretKey,am,detailTime);

//        tdsc.verify(pairing,tdsc.mpk,dwPublicSecretKey,policy,tdscSignature.getMessage(),tdscSignature,detailTime);
        List<Integer> dm = new ArrayList<>(Arrays.asList(0,1));//允许修改的消息的下标
        String messageChg="01,10,22,33,44,55,66,77,88,99";
        List<byte[]> msan = m;
        msan.set(0,"01".getBytes());
        msan.set(1,"10".getBytes());
        TDSCSignature tdscSignatureChg = tdsc.signChg(pairing,tdsc.mpk,dwPublicSecretKey,messageChg,msan,policy,tdscSignature,dm,auAttrSecretKey,detailTime);
        tdsc.verify(pairing,tdsc.mpk,dwPublicSecretKey,policy,tdscSignatureChg.getMessage(),tdscSignatureChg,detailTime);
    }
}
