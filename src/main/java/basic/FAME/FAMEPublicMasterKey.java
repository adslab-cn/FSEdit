package basic.FAME;

import lombok.AllArgsConstructor;
import lombok.Getter;

@AllArgsConstructor
@Getter
public class FAMEPublicMasterKey {
    FAMEPublicKey famePublicKey;
    FAMEMasterKey fameMasterKey;
}
