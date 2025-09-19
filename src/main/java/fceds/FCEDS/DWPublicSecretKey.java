package fceds.FCEDS;

import basic.EQS.EQSPublicKey;
import basic.EQS.EQSSecretKey;
import basic.PairingUtils;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import fceds.tabs.TABSSecretKey;

import java.io.IOException;
import java.io.Serializable;
import java.util.Map;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class DWPublicSecretKey  implements Serializable {
    transient private EQSPublicKey pkDW;
    private EQSSecretKey skDW;
    private TABSSecretKey AskdID_SDW;

    public void getLen(Map<String, Long> detailSize){
        try {
            long len =PairingUtils.SerCipherParameter(skDW).length;
            long len1 =PairingUtils.SerCipherParameter(AskdID_SDW).length;
            detailSize.put("sigKeySize_EQS",len);
            detailSize.put("sigKeySize_TABS",len1);
            detailSize.put("sigKeySize",len+len1);
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

}
