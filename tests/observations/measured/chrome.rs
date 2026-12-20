//! Measured chrome populations; no version or OS projection.
use super::*;
mod v113;
mod v114;
mod v115;
mod v116;
mod v117;
mod v118;
mod v119;
mod v120;
mod v121;
mod v122;
mod v123;
mod v124;
mod v125;
mod v126;
mod v127;
mod v128;
mod v129;
mod v130;
mod v131;
mod v132;
mod v133;
mod v134;
mod v135;
mod v136;
mod v137;
mod v138;
mod v139;
mod v140;
mod v141;
mod v142;
mod v143;
mod v144;
mod v145;
mod v146;
mod v147;
mod v148;
mod v149;
mod v150;
mod v151;
mod v152;
mod v153;
mod v154;
mod v155;
mod v156;
mod v157;
mod v158;

const LOADERS: &[fn() -> Vec<Profile>] = &[
    v113::profiles,
    v114::profiles,
    v115::profiles,
    v116::profiles,
    v117::profiles,
    v118::profiles,
    v119::profiles,
    v120::profiles,
    v121::profiles,
    v122::profiles,
    v123::profiles,
    v124::profiles,
    v125::profiles,
    v126::profiles,
    v127::profiles,
    v128::profiles,
    v129::profiles,
    v130::profiles,
    v131::profiles,
    v132::profiles,
    v133::profiles,
    v134::profiles,
    v135::profiles,
    v136::profiles,
    v137::profiles,
    v138::profiles,
    v139::profiles,
    v140::profiles,
    v141::profiles,
    v142::profiles,
    v143::profiles,
    v144::profiles,
    v145::profiles,
    v146::profiles,
    v147::profiles,
    v148::profiles,
    v149::profiles,
    v150::profiles,
    v151::profiles,
    v152::profiles,
    v153::profiles,
    v154::profiles,
    v155::profiles,
    v156::profiles,
    v157::profiles,
    v158::profiles,
];

pub(super) fn profiles() -> Vec<Profile> {
    LOADERS.iter().flat_map(|load| load()).collect()
}
