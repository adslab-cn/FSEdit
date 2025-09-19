package mytest.pass;

import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import mytest.pass.TOABS.TOABSPartSignature;

import java.util.*;

public class PASSMain {
    public static void main(String[] args){
//        String pairingParameterPath = "params/a_160_512.properties";//对称
        String pairingParameterPath = "params/a.properties";//非对称
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        PASS pass = new PASS();
        int l=10;//eqs
        int n=58;//abepun31  bloomfilter  atrnum=4
        int k=10;//abepun31  bloomfilter
        int d=9;
        Set<String> allAttr = new HashSet<>();
        Set<String> signAttr = new HashSet<>();
        for(int i=0;i<4;i++){
            signAttr.add(String.valueOf(i+200));
        }
//        Set<String> sanAttr =  new HashSet<>();
//        for(int i=0;i<3;i++){
//            sanAttr.add(String.valueOf(i+200));
//        }
//        sanAttr.add(String.valueOf(7+200));
        String[] sanAttr = new String[]{"200","201","202","207"};

        Set<String> omigaStar = new HashSet<>();
        for(int i=0;i<9;i++){
            omigaStar.add(String.valueOf(i+200));
        }
        //原消息
        String message="00,11,22,33,44,55,66,77,88,99";
        String[] re = message.split(",");
        List<byte[]> mByte = new ArrayList<>();
        for(int i=0;i<re.length;i++){
            mByte.add(re[i].getBytes());
        }
        String policy = "200 and 201 and 202 and 207";
        List<Integer> am = new ArrayList<>(Arrays.asList(0,1,2));
        Set<String> sanAttrSet = new HashSet<>();
        Collections.addAll(sanAttrSet, sanAttr);

        try {
            PASSMasterPublicKey mpk = pass.setUp(pairing,l,n,k,allAttr,d);
            PASSSignerPublicSecretKey signerKey = pass.signKGen(pairing,mpk,"signer1",signAttr);
            PASSSanitizerPublicSecretKey sanitizerKey  = pass.sanKGen(pairing,mpk,"sanitizer1",sanAttr);
            //签名消息
            TOABSPartSignature signOutSignature = pass.signOut(pairing,mpk,signerKey.getToabsUserPrivateKey(),signAttr,3,omigaStar);
            Map<String, Long> detailTime = new HashMap<>();
            PASSSignature signSignature = pass.sign(pairing,mpk,signerKey,signOutSignature,message,mByte,am,policy,detailTime);
            Boolean res = pass.verify(pairing,mpk,signerKey,sanitizerKey,signSignature,message,mByte,detailTime);
            //净化消息1
            TOABSPartSignature sanOutSignature = pass.sanitizeOut(pairing,mpk,sanitizerKey.getToabsUserPrivateKey(),sanAttrSet,3,omigaStar);
            List<Integer> dm = new ArrayList<>(Arrays.asList(0,1));
            String messageChg="01,10,22,33,44,55,66,77,88,99";
            List<byte[]> msanByte = mByte;
            msanByte.set(0,"01".getBytes());
            msanByte.set(1,"10".getBytes());
            PASSSignature sanSignature = pass.sanitize(pairing,mpk,signerKey,sanitizerKey,signSignature,policy,dm,messageChg,msanByte,sanOutSignature,detailTime);
            Boolean res1 = pass.verify(pairing,mpk,signerKey,sanitizerKey,sanSignature,messageChg,msanByte,detailTime);

            //净化消息2
            List<Integer> dm1 = new ArrayList<>(Arrays.asList(0));
            String messageChg1="01,11,22,33,44,55,66,77,88,99";
            List<byte[]> msanByte1 = mByte;
            msanByte.set(0,"64".getBytes());
            PASSSignature sanSignature1 = pass.sanitize(pairing,mpk,signerKey,sanitizerKey,signSignature,policy,dm1,messageChg1,msanByte1,sanOutSignature,detailTime);
            Boolean res2 = pass.verify(pairing,mpk,signerKey,sanitizerKey,sanSignature1,messageChg1,msanByte1,detailTime);

            //穿刺净化消息1
//            PASSSanitizerPublicSecretKey punSanitizerKey = pass.puncture(pairing,mpk,sanitizerKey,sanSignature);
//            //净化已穿刺的密文失败 ok
//            PASSSignature sanSignature0 = pass.sanitize(pairing,mpk,signerKey,punSanitizerKey,sanSignature,policy,dm1,messageChg1,msanByte1,sanOutSignature);
//            if(sanSignature0!=null){
//                Boolean res3 = pass.verify(pairing,mpk,signerKey,punSanitizerKey,sanSignature0,messageChg1,msanByte1);
//            }
//
//            Boolean res4 = pass.verify(pairing,mpk,signerKey,punSanitizerKey,sanSignature1,messageChg1,msanByte1);

//            Boolean res3 = pass.verify(pairing,mpk,signerKey,sanitizerKey,sanSignature,messageChg,msanByte);

        }catch (Exception e){
            e.printStackTrace();
        }

    }
}
